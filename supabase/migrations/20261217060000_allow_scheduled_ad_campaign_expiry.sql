-- Permit the scheduled Staging expiry routine to perform only the
-- approved -> expired status transition. All advertiser/admin and payment
-- protections remain in place for every other campaign update.

create or replace function private.validate_ad_campaign_package()
returns trigger
language plpgsql
set search_path to ''
as $function$
declare
  v_package public.ad_packages%rowtype;
  v_require_active boolean := false;
  v_is_expiry_transition boolean := false;
begin
  v_is_expiry_transition :=
    tg_op = 'UPDATE'
    and old.status = 'approved'
    and new.status = 'expired'
    and current_setting('app.expiring_ad_campaigns', true) = 'on'
    and new.id is not distinct from old.id
    and new.advertiser_id is not distinct from old.advertiser_id
    and new.package_id is not distinct from old.package_id
    and new.title is not distinct from old.title
    and new.description is not distinct from old.description
    and new.destination_url is not distinct from old.destination_url
    and new.image_path is not distinct from old.image_path
    and new.placement is not distinct from old.placement
    and new.starts_at is not distinct from old.starts_at
    and new.ends_at is not distinct from old.ends_at
    and new.admin_note is not distinct from old.admin_note
    and new.created_at is not distinct from old.created_at;

  if not public.is_app_admin() and not v_is_expiry_transition then
    if tg_op = 'INSERT' and new.status <> 'draft' then
      raise exception 'New advertiser campaigns must start as drafts';
    end if;
    if tg_op = 'UPDATE' and (
      new.advertiser_id is distinct from auth.uid()
      or new.status not in ('draft','pending_review','paused')
    ) then
      raise exception 'Advertisers may only manage their own draft or review campaigns';
    end if;
  end if;

  if tg_op = 'INSERT' then
    v_require_active := true;
  else
    v_require_active := new.package_id is distinct from old.package_id;
  end if;

  select * into v_package from public.ad_packages where id = new.package_id;
  if not found or (v_require_active and not v_package.is_active) then
    raise exception 'Choose an active advertising package';
  end if;
  if not (new.placement = any(v_package.placements)) then
    raise exception 'This placement is not included in the selected package';
  end if;
  return new;
end;
$function$;

create or replace function public.expire_ad_campaigns()
returns integer
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
  affected_count integer;
begin
  perform set_config('app.expiring_ad_campaigns', 'on', true);

  update public.ad_campaigns
     set status = 'expired'
   where status = 'approved'
     and ends_at is not null
     and ends_at <= now();

  get diagnostics affected_count = row_count;
  return affected_count;
end;
$function$;

revoke all on function public.expire_ad_campaigns() from public, anon, authenticated;
