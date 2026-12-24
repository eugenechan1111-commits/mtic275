# Switching on the secure login

The new `index.html`, the migration and the function must go live together.
The app is unavailable until steps 1-5 are done.

1. Resume the Supabase project and take a backup.
2. Run `supabase/migrations/20261224000000_secure_login.sql`.
   The old login and open data access stop working from here.
3. Deploy the `manage-users` function (keep JWT verification on).
4. Create the first admin. In the Supabase dashboard: Authentication > Users > Add user,
   email `admin@mtic275.local`, a strong new password, **Auto Confirm User** on.
   Then run in the SQL editor:

   ```sql
   insert into public.profiles (id, username, name, role)
   select id, 'admin', 'Administrator', 'admin'
   from auth.users where email = 'admin@mtic275.local';
   ```
5. Deploy the new `index.html`. Sign in with username `admin`.
6. Re-create the other users on the Users page, with **new** passwords. The old password
   hashes were readable by anyone, so old passwords must not be reused.
7. In Authentication > Sign In / Providers, turn off "Allow new users to sign up".
8. Run the Supabase security advisor and check for leftover open policies or views.
   Once everyone can sign in: `drop table public.users;`

Forgotten admin password: another admin can set it on the Users page, or reset it in the
Supabase dashboard. There is deliberately no reset on the login screen.
