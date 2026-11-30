-- Supabase read-only permissions audit for family profile data and private photo buckets.
-- Run in SQL Editor with a role that can inspect catalog metadata. Every statement
-- below is a SELECT; this file does not change application data or database settings.

-- 1) Table ACL entries as stored in PostgreSQL, including grant options.
select
  n.nspname as schema_name,
  c.relname as object_name,
  case c.relkind when 'r' then 'table' when 'p' then 'partitioned table' else c.relkind::text end as object_type,
  coalesce(grantee.rolname, 'PUBLIC') as grantee,
  grantor.rolname as grantor,
  acl.privilege_type,
  acl.is_grantable
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
cross join lateral aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) as acl
left join pg_roles grantee on grantee.oid = acl.grantee
left join pg_roles grantor on grantor.oid = acl.grantor
where n.nspname = 'public'
  and c.relname = 'family_members_new'
order by grantee, acl.privilege_type;

-- 2) Explicit table-level grants reported by information_schema.
select
  table_schema,
  table_name,
  grantee,
  privilege_type,
  is_grantable
from information_schema.role_table_grants
where table_schema = 'public'
  and table_name = 'family_members_new'
order by grantee, privilege_type;

-- 3) Explicit per-column grants. Check especially the lineage columns in the result.
select
  table_schema,
  table_name,
  column_name,
  grantee,
  privilege_type,
  is_grantable
from information_schema.column_privileges
where table_schema = 'public'
  and table_name = 'family_members_new'
order by column_name, grantee, privilege_type;

-- 4) Effective UPDATE access for standard Supabase roles, including inherited ACLs.
-- False is expected for ordinary family members on the four lineage columns.
with principals(role_name) as (
  values ('anon'), ('authenticated'), ('service_role'), (current_user::text)
), columns_to_check(column_name) as (
  values ('branch_code'), ('parent_code'), ('full_name'), ('created_at'),
         ('birth_date'), ('birth_place'), ('death_date'), ('occupation'), ('bio'), ('photo_url')
)
select
  p.role_name,
  c.column_name,
  has_table_privilege(p.role_name, 'public.family_members_new', 'UPDATE') as has_table_update,
  has_column_privilege(p.role_name, 'public.family_members_new', c.column_name, 'UPDATE') as has_column_update
from principals p
cross join columns_to_check c
order by p.role_name, c.column_name;

-- 5) Effective SELECT and UPDATE table-level privileges for the same roles.
with principals(role_name) as (
  values ('anon'), ('authenticated'), ('service_role'), (current_user::text)
)
select
  role_name,
  has_table_privilege(role_name, 'public.family_members_new', 'SELECT') as has_table_select,
  has_table_privilege(role_name, 'public.family_members_new', 'UPDATE') as has_table_update
from principals
order by role_name;

-- 6) RLS enabled/forced state on the family table.
select
  n.nspname as schema_name,
  c.relname as table_name,
  c.relrowsecurity as row_level_security_enabled,
  c.relforcerowsecurity as row_level_security_forced
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public'
  and c.relname = 'family_members_new';

-- 7) Every current RLS policy on the table, including command, roles, USING,
-- WITH CHECK, and permissive/restrictive mode. Review all applicable policies:
-- permissive policies combine with OR; restrictive policies combine with AND.
select
  schemaname,
  tablename,
  policyname,
  permissive,
  roles,
  cmd,
  qual as using_expression,
  with_check as check_expression
from pg_policies
where schemaname = 'public'
  and tablename = 'family_members_new'
order by policyname;

-- 8) Existing photo buckets and whether either is marked public.
select
  id as bucket_id,
  name as bucket_name,
  public as bucket_is_public,
  file_size_limit,
  allowed_mime_types
from storage.buckets
where id in ('family-photos-pending', 'family-photos')
order by id;

-- 9) All current Storage object policies. These expressions show the bucket filters
-- and role checks used for the pending and approved photo paths.
select
  schemaname,
  tablename,
  policyname,
  permissive,
  roles,
  cmd,
  qual as using_expression,
  with_check as check_expression
from pg_policies
where schemaname = 'storage'
  and tablename = 'objects'
order by policyname;

-- 10) Effective object-table rights for Supabase application roles. These are
-- database ACLs; object policies above additionally constrain row-level access.
with principals(role_name) as (
  values ('anon'), ('authenticated'), ('service_role'), (current_user::text)
)
select
  role_name,
  has_table_privilege(role_name, 'storage.objects', 'SELECT') as can_select_objects,
  has_table_privilege(role_name, 'storage.objects', 'INSERT') as can_insert_objects,
  has_table_privilege(role_name, 'storage.objects', 'UPDATE') as can_update_objects,
  has_table_privilege(role_name, 'storage.objects', 'DELETE') as can_delete_objects
from principals
order by role_name;
