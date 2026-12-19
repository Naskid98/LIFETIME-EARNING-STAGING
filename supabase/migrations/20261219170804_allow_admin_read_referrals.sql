create policy "Admins can view referrals"
on public.referrals
for select
to authenticated
using (public.is_app_admin());
