-- Guard advertiser, campaign, and advertiser-payment status transitions.
-- Staging migration only. This migration does not rewrite existing rows.

create or replace function private.guard_advertiser_status_transition()
returns trigger
language plpgsql
set search_path = ''
as $function$
begin
  if new.verification_status is not distinct from old.verification_status then
    return new;
  end if;

  if not public.is_app_admin() then
    raise exception 'Only an administrator can change advertiser verification status'
      using errcode = '42501';
  end if;

  if not (
    (old.verification_status = 'pending' and new.verification_status in ('approved','rejected'))
    or (old.verification_status = 'rejected' and new.verification_status = 'pending')
    or (old.verification_status = 'approved' and new.verification_status = 'suspended')
    or (old.verification_status = 'suspended' and new.verification_status = 'approved')
  ) then
    raise exception 'Invalid advertiser status transition: % -> %',
      old.verification_status, new.verification_status
      using errcode = '23514';
  end if;

  return new;
end;
$function$;

revoke all on function private.guard_advertiser_status_transition() from public, anon, authenticated, service_role;

drop trigger if exists zz_guard_advertiser_status_transition on public.advertiser_profiles;
create trigger zz_guard_advertiser_status_transition
before update of verification_status on public.advertiser_profiles
for each row execute function private.guard_advertiser_status_transition();


create or replace function private.guard_ad_campaign_status_transition()
returns trigger
language plpgsql
set search_path = ''
as $function$
declare
  v_is_admin boolean;
  v_is_scheduled_expiry boolean := false;
begin
  if new.status is not distinct from old.status then
    return new;
  end if;

  v_is_admin := public.is_app_admin();

  -- Preserve the existing scheduled expiry mechanism. It may change status only.
  v_is_scheduled_expiry :=
    old.status = 'approved'
    and new.status = 'expired'
    and current_setting('app.expiring_ad_campaigns', true) = 'on'
    and (to_jsonb(new) - 'status') = (to_jsonb(old) - 'status');

  if v_is_scheduled_expiry then
    return new;
  end if;

  if v_is_admin then
    if (old.status in ('draft','pending_review') and new.status in ('approved','rejected'))
       or (old.status = 'approved' and new.status = 'paused') then
      null;
    elsif old.status = 'paused' and new.status = 'approved' then
      if new.starts_at is null or new.ends_at is null or new.ends_at <= now() then
        raise exception 'A paused campaign can only be reactivated before its end date'
          using errcode = '23514';
      end if;
    else
      raise exception 'Invalid admin campaign status transition: % -> %',
        old.status, new.status
        using errcode = '23514';
    end if;
  else
    if new.advertiser_id is distinct from auth.uid() then
      raise exception 'Advertisers may only change the status of their own campaigns'
        using errcode = '42501';
    end if;

    if not (
      (old.status = 'draft' and new.status = 'pending_review')
      or (old.status = 'pending_review' and new.status = 'draft')
      or (old.status = 'rejected' and new.status = 'draft')
      or (old.status = 'approved' and new.status = 'paused')
      or (old.status = 'paused' and new.status = 'pending_review')
    ) then
      raise exception 'Invalid advertiser campaign status transition: % -> %',
        old.status, new.status
        using errcode = '23514';
    end if;
  end if;

  return new;
end;
$function$;

revoke all on function private.guard_ad_campaign_status_transition() from public, anon, authenticated, service_role;

drop trigger if exists zz_guard_ad_campaign_status_transition on public.ad_campaigns;
create trigger zz_guard_ad_campaign_status_transition
before update of status on public.ad_campaigns
for each row execute function private.guard_ad_campaign_status_transition();


create or replace function private.guard_ad_payment_status_transition()
returns trigger
language plpgsql
set search_path = ''
as $function$
begin
  if tg_op = 'INSERT' then
    -- Manual transfer submissions must start pending. Staging mock inserts
    -- retain their existing dedicated admin-only validator.
    if new.payment_method <> 'staging_mock' and new.status <> 'pending' then
      raise exception 'New advertiser payment requests must start pending'
        using errcode = '23514';
    end if;
    return new;
  end if;

  -- A reviewed request is immutable. Refunds require a separate audited workflow,
  -- which is not part of this migration.
  if old.status in ('verified','rejected','refunded') then
    raise exception 'Reviewed payment requests are immutable'
      using errcode = '23514';
  end if;

  if new.status is distinct from old.status then
    if not public.is_app_admin() then
      raise exception 'Only an administrator can review advertiser payments'
        using errcode = '42501';
    end if;

    if old.status <> 'pending' or new.status not in ('verified','rejected') then
      raise exception 'Invalid advertiser payment status transition: % -> %',
        old.status, new.status
        using errcode = '23514';
    end if;

    if new.status = 'verified' then
      if new.verified_by is distinct from auth.uid() or new.verified_at is null then
        raise exception 'Verified payments must record the reviewing administrator and timestamp'
          using errcode = '23514';
      end if;
      if new.payment_method <> 'staging_mock' and new.proof_path is null then
        raise exception 'Payment proof is required before verification'
          using errcode = '23514';
      end if;
    elsif new.status = 'rejected' then
      if new.verified_by is not null or new.verified_at is not null then
        raise exception 'Rejected payments cannot contain verification metadata'
          using errcode = '23514';
      end if;
    end if;
  elsif not public.is_app_admin() then
    raise exception 'Only an administrator can update an advertiser payment request'
      using errcode = '42501';
  end if;

  return new;
end;
$function$;

revoke all on function private.guard_ad_payment_status_transition() from public, anon, authenticated, service_role;

drop trigger if exists zz_guard_ad_payment_status_transition on public.ad_payment_requests;
create trigger zz_guard_ad_payment_status_transition
before insert or update on public.ad_payment_requests
for each row execute function private.guard_ad_payment_status_transition();

-- Keep these trigger functions internal; trigger execution does not require client EXECUTE.
