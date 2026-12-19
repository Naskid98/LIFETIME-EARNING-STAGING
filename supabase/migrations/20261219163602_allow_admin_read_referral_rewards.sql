grant select on table public.referral_rewards to authenticated;

create policy "Admins can view referral rewards"
on public.referral_rewards
for select
to authenticated
using (public.is_app_admin());
