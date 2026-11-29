-- Additive, data-preserving migration for family profiles and moderated suggestions.
-- Does not modify family-member names, branch codes, or parent links.

begin;

alter table public.family_members_new
  add column if not exists birth_date date,
  add column if not exists birth_place text,
  add column if not exists death_date date,
  add column if not exists occupation text,
  add column if not exists bio text,
  add column if not exists photo_url text;

alter table public.family_member_suggestions
  add column if not exists note text,
  add column if not exists review_id uuid default gen_random_uuid(),
  add column if not exists reviewed_by uuid references auth.users(id);

update public.family_member_suggestions
set review_id = gen_random_uuid()
where review_id is null;

create unique index if not exists family_member_suggestions_review_id_uidx
  on public.family_member_suggestions(review_id);
create index if not exists family_member_suggestions_pending_created_idx
  on public.family_member_suggestions(status, created_at desc);

-- Keep existing policy set intact, but ensure RLS is enabled. Restrictive policies
-- below bound any pre-existing permissive policies to authenticated family access.
alter table public.family_members_new enable row level security;
alter table public.family_member_suggestions enable row level security;

drop policy if exists family_profiles_authenticated_read_guard on public.family_members_new;
create policy family_profiles_authenticated_read_guard
  on public.family_members_new as restrictive for select to authenticated
  using (auth.uid() is not null);

drop policy if exists family_suggestions_insert_guard on public.family_member_suggestions;
create policy family_suggestions_insert_guard
  on public.family_member_suggestions as restrictive for insert to authenticated
  with check (auth.uid() is not null and suggested_by = auth.uid());
drop policy if exists family_suggestions_admin_read_guard on public.family_member_suggestions;
create policy family_suggestions_admin_read_guard
  on public.family_member_suggestions as restrictive for select to authenticated
  using (public.is_family_admin());
drop policy if exists family_suggestions_admin_update_guard on public.family_member_suggestions;
create policy family_suggestions_admin_update_guard
  on public.family_member_suggestions as restrictive for update to authenticated
  using (public.is_family_admin())
  with check (public.is_family_admin());

-- Use the already-existing private buckets. Explicitly keep them private.
update storage.buckets set public = false
where id in ('family-photos-pending', 'family-photos');

-- Restrictive rules prevent a broader legacy permissive rule from making these
-- images public. Existing permissive policies remain in place for compatibility.
drop policy if exists family_pending_upload_guard on storage.objects;
create policy family_pending_upload_guard
  on storage.objects as restrictive for insert to authenticated
  with check (
    bucket_id = 'family-photos-pending'
    and (storage.foldername(name))[1] = auth.uid()::text
  );
drop policy if exists family_pending_admin_read_guard on storage.objects;
create policy family_pending_admin_read_guard
  on storage.objects as restrictive for select to authenticated
  using (bucket_id <> 'family-photos-pending' or public.is_family_admin());
drop policy if exists family_photos_authenticated_read_guard on storage.objects;
create policy family_photos_authenticated_read_guard
  on storage.objects as restrictive for select to authenticated
  using (bucket_id <> 'family-photos' or auth.uid() is not null);
drop policy if exists family_photos_admin_write_guard on storage.objects;
create policy family_photos_admin_write_guard
  on storage.objects as restrictive for all to authenticated
  using (
    bucket_id not in ('family-photos', 'family-photos-pending')
    or public.is_family_admin()
  )
  with check (
    bucket_id not in ('family-photos', 'family-photos-pending')
    or public.is_family_admin()
  );

-- Permissive policies allow the intended access even if the project has no prior
-- bucket policies; restrictive policies above still constrain all applicable rules.
drop policy if exists family_pending_upload_access on storage.objects;
create policy family_pending_upload_access
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'family-photos-pending'
    and (storage.foldername(name))[1] = auth.uid()::text
  );
drop policy if exists family_pending_admin_read_access on storage.objects;
create policy family_pending_admin_read_access
  on storage.objects for select to authenticated
  using (bucket_id = 'family-photos-pending' and public.is_family_admin());
drop policy if exists family_approved_authenticated_read_access on storage.objects;
create policy family_approved_authenticated_read_access
  on storage.objects for select to authenticated
  using (bucket_id = 'family-photos' and auth.uid() is not null);
drop policy if exists family_approved_admin_write_access on storage.objects;
create policy family_approved_admin_write_access
  on storage.objects for all to authenticated
  using (bucket_id = 'family-photos' and public.is_family_admin())
  with check (bucket_id = 'family-photos' and public.is_family_admin());

commit;
