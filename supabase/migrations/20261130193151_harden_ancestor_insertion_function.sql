create schema if not exists private authorization postgres;
revoke all on schema private from public;
revoke all on schema private from anon;
grant usage on schema private to authenticated;

create or replace function private.insert_family_ancestor_impl(p_child_branch_code text, p_new_father_name text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_parent_code text;
  v_child_name text;
  v_new_name text := nullif(btrim(p_new_father_name), '');
  v_next_suffix bigint;
  v_new_code text;
  v_new_child_code text;
  v_moved_count integer;
  v_pending_count integer := 0;
  v_token text := md5(clock_timestamp()::text || txid_current()::text);
begin
  if auth.uid() is null or not public.is_family_admin() then
    raise exception 'غير مصرح: هذه العملية متاحة لمدير العائلة فقط.';
  end if;
  if p_child_branch_code is null or btrim(p_child_branch_code) = '' then
    raise exception 'اختر الفرد الذي تريد إدخال الأب الجديد فوقه.';
  end if;
  if v_new_name is null then raise exception 'اكتب اسم الأب الجديد.'; end if;

  lock table public.family_members_new in exclusive mode;
  lock table public.family_member_suggestions in exclusive mode;

  select m.parent_code, m.full_name into v_parent_code, v_child_name
  from public.family_members_new m where m.branch_code = p_child_branch_code for update;

  if not found then raise exception 'لم يتم العثور على الفرد المحدد. حدّث قائمة الأفراد وحاول مجدداً.'; end if;
  if v_parent_code is null then raise exception 'لا يمكن إدخال أب فوق أصل الشجرة الرئيسي.'; end if;
  if not exists (select 1 from public.family_members_new p where p.branch_code = v_parent_code) then
    raise exception 'بيانات الأب الحالي غير مكتملة؛ أوقفنا العملية لحماية الشجرة.';
  end if;
  if exists (
    select 1 from public.family_members_new c join public.family_members_new p on p.branch_code = c.parent_code
    where left(c.branch_code, length(p.branch_code)) <> p.branch_code
  ) then raise exception 'يوجد عدم تطابق مسبق بين بعض أكواد الفروع وعلاقات الأبوة؛ لم يتم إجراء أي تغيير.'; end if;
  if exists (
    select 1 from public.family_members_new c where c.parent_code = v_parent_code
      and substring(c.branch_code from length(v_parent_code) + 1) !~ '^[0-9]+$'
  ) then raise exception 'صيغة أحد أكواد أبناء الأب الحالي غير متوقعة؛ لم يتم إجراء أي تغيير.'; end if;

  select coalesce(max(substring(c.branch_code from length(v_parent_code) + 1)::bigint), 0) + 1
  into v_next_suffix from public.family_members_new c where c.parent_code = v_parent_code;
  v_new_code := v_parent_code || v_next_suffix::text;
  v_new_child_code := v_new_code || '1';
  if exists (select 1 from public.family_members_new where branch_code in (v_new_code, v_new_child_code)) then
    raise exception 'تعذر إنشاء رموز فروع فريدة للأب الجديد وطفله؛ لم يتم إجراء أي تغيير.';
  end if;

  drop table if exists pg_temp.family_recode_map;
  create temporary table family_recode_map (
    old_code text primary key, temp_code text not null unique, new_code text not null unique
  ) on commit drop;

  insert into pg_temp.family_recode_map(old_code, temp_code, new_code)
  with recursive subtree(branch_code, parent_code, path) as (
    select m.branch_code, m.parent_code, array[m.branch_code]
    from public.family_members_new m where m.branch_code = p_child_branch_code
    union all
    select c.branch_code, c.parent_code, s.path || c.branch_code
    from public.family_members_new c join subtree s on c.parent_code = s.branch_code
    where not c.branch_code = any(s.path)
  )
  select s.branch_code,
    '!recode!' || v_token || '!' || row_number() over (order by length(s.branch_code), s.branch_code)::text,
    v_new_child_code || substring(s.branch_code from length(p_child_branch_code) + 1)
  from subtree s;

  select count(*)::integer into v_moved_count from pg_temp.family_recode_map;
  if v_moved_count < 1 then raise exception 'لم يتم تحديد أفراد لإعادة ترميزهم؛ لم يتم إجراء أي تغيير.'; end if;
  if exists (select 1 from pg_temp.family_recode_map mp where left(mp.old_code, length(p_child_branch_code)) <> p_child_branch_code) then
    raise exception 'اكتُشف فرع لا يتبع رمز الفرد المحدد؛ أوقفنا العملية لحماية البيانات.';
  end if;

  insert into public.family_members_new(branch_code, full_name, parent_code) values (v_new_code, v_new_name, v_parent_code);

  update public.family_members_new m
  set branch_code = mp.temp_code,
    parent_code = case when m.branch_code = p_child_branch_code then v_new_code
      else (select parent_mp.temp_code from pg_temp.family_recode_map parent_mp where parent_mp.old_code = m.parent_code) end
  from pg_temp.family_recode_map mp where m.branch_code = mp.old_code;

  update public.family_members_new m
  set branch_code = mp.new_code,
    parent_code = coalesce((select parent_mp.new_code from pg_temp.family_recode_map parent_mp where parent_mp.temp_code = m.parent_code),m.parent_code)
  from pg_temp.family_recode_map mp where m.branch_code = mp.temp_code;

  update public.family_member_suggestions s set branch_code = mp.new_code
  from pg_temp.family_recode_map mp where s.branch_code = mp.old_code and s.status = 'pending';
  get diagnostics v_pending_count = row_count;

  return jsonb_build_object(
    'new_father_name',v_new_name,'new_father_branch_code',v_new_code,
    'child_name',v_child_name,'child_new_branch_code',v_new_child_code,
    'moved_member_count',v_moved_count,'pending_suggestions_updated',v_pending_count
  );
end;
$function$;

revoke execute on function private.insert_family_ancestor_impl(text,text) from public, anon;
grant execute on function private.insert_family_ancestor_impl(text,text) to authenticated;

create or replace function public.insert_family_ancestor(p_child_branch_code text, p_new_father_name text)
returns jsonb
language sql
security invoker
set search_path = ''
as $wrapper$
  select private.insert_family_ancestor_impl(p_child_branch_code,p_new_father_name);
$wrapper$;

revoke execute on function public.insert_family_ancestor(text,text) from public, anon;
grant execute on function public.insert_family_ancestor(text,text) to authenticated;
