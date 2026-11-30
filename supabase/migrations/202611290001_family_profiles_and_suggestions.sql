-- Additive, data-preserving migration for family profiles and moderated suggestions.
-- This file is reviewed and committed only; it is NOT executed against Supabase.
-- It does not update or delete existing names, branch codes, or parent links.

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

alter table public.family_members_new enable row level security;
alter table public.family_member_suggestions enable row level security;

-- Preserve existing SELECT policy behavior; this migration adds no SELECT grants
-- and does not replace existing family SELECT policies.
drop policy if exists family_profiles_authenticated_read_guard on public.family_members_new;
create policy family_profiles_authenticated_read_guard
  on public.family_members_new as restrictive for select to authenticated
  using (auth.uid() is not null);

-- Profile writes are column-limited and administrator-only. Lineage fields are
-- explicitly excluded from authenticated UPDATE privileges.
revoke update on table public.family_members_new from public, anon, authenticated;
revoke update (branch_code, full_name, parent_code, created_at,
               birth_date, birth_place, death_date, occupation, bio, photo_url)
  on table public.family_members_new from public, anon, authenticated;
grant update (birth_date, birth_place, death_date, occupation, bio, photo_url)
  on table public.family_members_new to authenticated;
drop policy if exists family_profiles_admin_update_guard on public.family_members_new;
create policy family_profiles_admin_update_guard
  on public.family_members_new as restrictive for update to authenticated
  using (public.is_family_admin())
  with check (public.is_family_admin());
drop policy if exists family_profiles_admin_update_access on public.family_members_new;
create policy family_profiles_admin_update_access
  on public.family_members_new for update to authenticated
  using (public.is_family_admin())
  with check (public.is_family_admin());

-- Suggestions are insertable only by the submitting authenticated account and
-- only in pending state. Restrictive guard keeps this true even if older permissive
-- INSERT policies are still installed.
drop policy if exists family_suggestions_insert_guard on public.family_member_suggestions;
create policy family_suggestions_insert_guard
  on public.family_member_suggestions as restrictive for insert to authenticated
  with check (
    auth.uid() is not null
    and suggested_by = auth.uid()
    and status = 'pending'
  );
drop policy if exists family_suggestions_member_insert_access on public.family_member_suggestions;
create policy family_suggestions_member_insert_access
  on public.family_member_suggestions for insert to authenticated
  with check (
    auth.uid() is not null
    and suggested_by = auth.uid()
    and status = 'pending'
  );

-- Only admins can read or update suggestions. The restrictive UPDATE guard
-- intersects with all permissive policies, so legacy broad UPDATE policies cannot
-- let a non-admin change status. Approval RPC below separately checks admin status.
drop policy if exists family_suggestions_admin_read_guard on public.family_member_suggestions;
create policy family_suggestions_admin_read_guard
  on public.family_member_suggestions as restrictive for select to authenticated
  using (public.is_family_admin());
drop policy if exists family_suggestions_admin_update_guard on public.family_member_suggestions;
create policy family_suggestions_admin_update_guard
  on public.family_member_suggestions as restrictive for update to authenticated
  using (public.is_family_admin())
  with check (public.is_family_admin());
drop policy if exists family_suggestions_admin_read_access on public.family_member_suggestions;
create policy family_suggestions_admin_read_access
  on public.family_member_suggestions for select to authenticated
  using (public.is_family_admin());
drop policy if exists family_suggestions_admin_update_access on public.family_member_suggestions;
create policy family_suggestions_admin_update_access
  on public.family_member_suggestions for update to authenticated
  using (public.is_family_admin())
  with check (public.is_family_admin());

-- Keep both existing buckets private. These exact IDs are the application's buckets.
update storage.buckets set public = false
where id in ('family-photos-pending', 'family-photos');

-- Pending images: authorized family members may only INSERT into their own UID
-- folder. SELECT, UPDATE, and DELETE are administrator-only, including when older
-- permissive storage policies remain installed.
drop policy if exists family_pending_upload_guard on storage.objects;
drop policy if exists family_pending_admin_read_guard on storage.objects;
drop policy if exists family_pending_objects_guard on storage.objects;
drop policy if exists family_pending_insert_guard on storage.objects;
drop policy if exists family_pending_select_guard on storage.objects;
drop policy if exists family_pending_update_guard on storage.objects;
drop policy if exists family_pending_delete_guard on storage.objects;
drop policy if exists family_pending_upload_access on storage.objects;
drop policy if exists family_pending_admin_read_access on storage.objects;
drop policy if exists family_pending_admin_update_access on storage.objects;
drop policy if exists family_pending_admin_delete_access on storage.objects;

create policy family_pending_insert_guard
  on storage.objects as restrictive for insert to authenticated
  with check (
    bucket_id <> 'family-photos-pending'
    or public.is_family_admin()
    or (public.is_family_authorized()
        and (storage.foldername(name))[1] = auth.uid()::text)
  );
create policy family_pending_select_guard
  on storage.objects as restrictive for select to authenticated
  using (bucket_id <> 'family-photos-pending' or public.is_family_admin());
create policy family_pending_update_guard
  on storage.objects as restrictive for update to authenticated
  using (bucket_id <> 'family-photos-pending' or public.is_family_admin())
  with check (bucket_id <> 'family-photos-pending' or public.is_family_admin());
create policy family_pending_delete_guard
  on storage.objects as restrictive for delete to authenticated
  using (bucket_id <> 'family-photos-pending' or public.is_family_admin());

create policy family_pending_upload_access
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'family-photos-pending'
    and (
      public.is_family_admin()
      or (public.is_family_authorized()
          and (storage.foldername(name))[1] = auth.uid()::text)
    )
  );
create policy family_pending_admin_read_access
  on storage.objects for select to authenticated
  using (bucket_id = 'family-photos-pending' and public.is_family_admin());
create policy family_pending_admin_update_access
  on storage.objects for update to authenticated
  using (bucket_id = 'family-photos-pending' and public.is_family_admin())
  with check (bucket_id = 'family-photos-pending' and public.is_family_admin());
create policy family_pending_admin_delete_access
  on storage.objects for delete to authenticated
  using (bucket_id = 'family-photos-pending' and public.is_family_admin());

-- Approved images remain private; authorized family members can read, admins alone
-- can insert, update, or delete them.
drop policy if exists family_photos_authenticated_read_guard on storage.objects;
drop policy if exists family_photos_admin_write_guard on storage.objects;
drop policy if exists family_approved_authenticated_read_access on storage.objects;
drop policy if exists family_approved_admin_write_access on storage.objects;
create policy family_photos_authenticated_read_guard
  on storage.objects as restrictive for select to authenticated
  using (bucket_id <> 'family-photos' or public.is_family_authorized());
create policy family_photos_admin_write_guard
  on storage.objects as restrictive for all to authenticated
  using (bucket_id <> 'family-photos' or public.is_family_admin())
  with check (bucket_id <> 'family-photos' or public.is_family_admin());
create policy family_approved_authenticated_read_access
  on storage.objects for select to authenticated
  using (bucket_id = 'family-photos' and public.is_family_authorized());
create policy family_approved_admin_write_access
  on storage.objects for all to authenticated
  using (bucket_id = 'family-photos' and public.is_family_admin())
  with check (bucket_id = 'family-photos' and public.is_family_admin());

-- Keep member-profile update + suggestion state transition atomic. NULL values in a
-- submitted suggestion are intentional clears, not omissions. Existing profile
-- fields are therefore replaced directly; photo_url remains unchanged when no new
-- photo was submitted.
create or replace function public.approve_family_member_suggestion(
  p_review_id uuid,
  p_approved_photo_url text default null
) returns boolean
language plpgsql
security definer
set search_path = public, auth
as $$
declare
  suggestion public.family_member_suggestions%rowtype;
  updated_count integer;
begin
  if not public.is_family_admin() then
    raise exception 'admin permission required' using errcode = '42501';
  end if;

  select * into suggestion
  from public.family_member_suggestions
  where review_id = p_review_id
  for update;

  if not found or suggestion.status <> 'pending' then
    raise exception 'suggestion is missing or already reviewed' using errcode = 'P0002';
  end if;

  if suggestion.photo_url is not null and p_approved_photo_url is null then
    raise exception 'approved image path is required for a photo suggestion' using errcode = '22023';
  end if;

  update public.family_members_new as member
  set birth_date = suggestion.birth_date,
      birth_place = suggestion.birth_place,
      death_date = suggestion.death_date,
      occupation = suggestion.occupation,
      bio = suggestion.bio,
      photo_url = case
        when suggestion.photo_url is not null then p_approved_photo_url
        else member.photo_url
      end
  where member.branch_code = suggestion.branch_code;

  get diagnostics updated_count = row_count;
  if updated_count <> 1 then
    raise exception 'target family member not found or branch_code is not unique' using errcode = 'P0002';
  end if;

  update public.family_member_suggestions
  set status = 'approved', reviewed_at = now(), reviewed_by = auth.uid()
  where review_id = p_review_id and status = 'pending';

  if not found then
    raise exception 'suggestion was concurrently reviewed' using errcode = '40001';
  end if;
  return true;
end;
$$;
revoke all on function public.approve_family_member_suggestion(uuid, text) from public, anon;
grant execute on function public.approve_family_member_suggestion(uuid, text) to authenticated;

commit;
