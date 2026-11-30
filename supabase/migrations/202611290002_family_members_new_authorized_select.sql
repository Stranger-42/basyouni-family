-- Restore authorized family read access to the existing family tree.
-- Additive and data-preserving: this migration adds only a SELECT RLS policy.
-- It does not change grants, Storage policies, profile columns, or lineage data.
-- No INSERT, UPDATE, or DELETE policy is created for family_members_new.

begin;

-- A permissive SELECT policy is required for rows to be visible under RLS.
-- The existing migration's restrictive authenticated-read guard (if installed)
-- remains in place and combines with this predicate using AND.
drop policy if exists family_members_new_authorized_select
  on public.family_members_new;
create policy family_members_new_authorized_select
  on public.family_members_new
  as permissive
  for select
  to authenticated
  using (public.is_family_authorized());

commit;
