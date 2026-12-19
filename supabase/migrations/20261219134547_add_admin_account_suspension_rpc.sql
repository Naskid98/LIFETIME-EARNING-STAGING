-- Trusted backend-only RPC. It atomically changes current suspension state and appends history.
create or replace function public.admin_set_account_suspension(
  p_actor_id uuid,
  p_target_user_id uuid,
  p_action text,
  p_reason text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_changed boolean := false;
begin
  if p_actor_id is null or p_target_user_id is null then
    raise exception 'Actor and target user are required.' using errcode = '22023';
  end if;
  if p_action not in ('suspend','reactivate') then
    raise exception 'Invalid account action.' using errcode = '22023';
  end if;
  if p_reason is null or char_length(btrim(p_reason)) < 10 or char_length(p_reason) > 1000 then
    raise exception 'Reason must contain 10 to 1000 characters.' using errcode = '22023';
  end if;
  if not exists (select 1 from public.app_admins a where a.user_id = p_actor_id) then
    raise exception 'Administrator authorization required.' using errcode = '42501';
  end if;
  if exists (select 1 from public.app_admins a where a.user_id = p_target_user_id) then
    raise exception 'Administrator accounts cannot be suspended through User Management.' using errcode = '42501';
  end if;
  if not exists (select 1 from auth.users u where u.id = p_target_user_id) then
    raise exception 'Target account was not found.' using errcode = 'P0002';
  end if;

  if p_action = 'suspend' then
    insert into public.account_suspensions(user_id, suspended_by, reason)
    values (p_target_user_id, p_actor_id, btrim(p_reason));
    v_changed := true;
  else
    delete from public.account_suspensions where user_id = p_target_user_id;
    v_changed := found;
    if not v_changed then
      raise exception 'This account is not currently suspended.' using errcode = 'P0002';
    end if;
  end if;

  insert into public.admin_user_actions(actor_id, target_user_id, action, reason)
  values (p_actor_id, p_target_user_id, p_action, btrim(p_reason));

  return jsonb_build_object('success', true, 'action', p_action, 'target_user_id', p_target_user_id);
end;
$$;

revoke all on function public.admin_set_account_suspension(uuid,uuid,text,text) from public, anon, authenticated;
grant execute on function public.admin_set_account_suspension(uuid,uuid,text,text) to service_role;
