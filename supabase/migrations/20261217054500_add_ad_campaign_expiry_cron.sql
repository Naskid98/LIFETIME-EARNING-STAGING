-- Staging ad campaign expiry automation.
-- Marks approved campaigns as expired after ends_at.
-- Runs every 15 minutes via pg_cron. No Production project is touched.

create extension if not exists pg_cron with schema pg_catalog;

create or replace function public.expire_ad_campaigns()
returns integer
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  affected_count integer;
begin
  update public.ad_campaigns
     set status = 'expired'
   where status = 'approved'
     and ends_at is not null
     and ends_at <= now();

  get diagnostics affected_count = row_count;
  return affected_count;
end;
$$;

-- This maintenance function is intended to be invoked only by pg_cron.
revoke all on function public.expire_ad_campaigns() from public, anon, authenticated;

do $$
declare
  existing_job record;
begin
  for existing_job in
    select jobid
      from cron.job
     where jobname = 'expire-ad-campaigns-staging'
  loop
    perform cron.unschedule(existing_job.jobid);
  end loop;

  perform cron.schedule(
    'expire-ad-campaigns-staging',
    '*/15 * * * *',
    'select public.expire_ad_campaigns();'
  );
end;
$$;
