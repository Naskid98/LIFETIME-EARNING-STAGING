alter table public.ad_payment_requests
  drop constraint if exists ad_payment_requests_payment_method_check;

alter table public.ad_payment_requests
  add constraint ad_payment_requests_payment_method_check
  check (payment_method = any (array['manual_transfer'::text, 'paystack'::text, 'staging_mock'::text]));

create or replace function private.enforce_staging_mock_payment()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $function$
begin
  if new.payment_method = 'staging_mock' then
    if (auth.jwt() ->> 'iss') is distinct from 'https://oscozsfwmrxpuigknrqu.supabase.co/auth/v1' then
      raise exception 'Staging mock payments are disabled outside the designated Staging project';
    end if;
    if not public.is_app_admin() then
      raise exception 'Only an administrator can create or change a Staging mock payment';
    end if;
    if new.status <> 'verified'
       or new.proof_path is not null
       or new.verified_by is distinct from auth.uid()
       or new.verified_at is null
       or new.admin_note is distinct from 'STAGING MOCK — NOT REAL MONEY' then
      raise exception 'Invalid Staging mock payment record';
    end if;
  end if;
  return new;
end;
$function$;

drop trigger if exists enforce_staging_mock_payment on public.ad_payment_requests;
create trigger enforce_staging_mock_payment
before insert or update on public.ad_payment_requests
for each row execute function private.enforce_staging_mock_payment();

create or replace function public.create_staging_mock_ad_payment(p_campaign_id uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_campaign record;
  v_payment_id uuid;
begin
  if auth.uid() is null or not public.is_app_admin() then
    raise exception 'Only an authenticated administrator can create a Staging mock payment';
  end if;

  if (auth.jwt() ->> 'iss') is distinct from 'https://oscozsfwmrxpuigknrqu.supabase.co/auth/v1' then
    raise exception 'Staging mock payments are disabled outside the designated Staging project';
  end if;

  select c.id, c.advertiser_id, c.package_id, c.status,
         p.price_kobo, p.is_active, a.verification_status
    into v_campaign
    from public.ad_campaigns c
    join public.ad_packages p on p.id = c.package_id
    join public.advertiser_profiles a on a.user_id = c.advertiser_id
   where c.id = p_campaign_id
   for update of c;

  if not found then
    raise exception 'Campaign, package, or advertiser profile was not found';
  end if;

  if v_campaign.status not in ('draft', 'pending_review') then
    raise exception 'Only Draft or Pending Review campaigns can receive a Staging mock payment';
  end if;
  if v_campaign.is_active is distinct from true then
    raise exception 'The campaign package must be active';
  end if;
  if v_campaign.verification_status is distinct from 'approved' then
    raise exception 'The advertiser profile must be approved';
  end if;

  if exists (
    select 1 from public.ad_payment_requests p
     where p.campaign_id = p_campaign_id and p.status = 'verified'
  ) then
    raise exception 'This campaign already has a verified payment';
  end if;

  insert into public.ad_payment_requests (
    advertiser_id, campaign_id, package_id, amount_kobo,
    payment_method, status, payer_name, transfer_reference,
    proof_path, admin_note, verified_by, verified_at
  ) values (
    v_campaign.advertiser_id, v_campaign.id, v_campaign.package_id,
    v_campaign.price_kobo, 'staging_mock', 'verified',
    'STAGING MOCK — NOT A REAL PAYMENT',
    'STAGING-MOCK-' || replace(gen_random_uuid()::text, '-', ''),
    null, 'STAGING MOCK — NOT REAL MONEY', auth.uid(), now()
  )
  returning id into v_payment_id;

  return v_payment_id;
end;
$function$;

revoke all on function public.create_staging_mock_ad_payment(uuid) from public, anon;
grant execute on function public.create_staging_mock_ad_payment(uuid) to authenticated;