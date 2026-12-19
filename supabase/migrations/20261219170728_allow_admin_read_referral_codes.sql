create policy "Admins can view referral codes"
on public.referral_codes
for select
to authenticated
using (public.is_app_admin());
