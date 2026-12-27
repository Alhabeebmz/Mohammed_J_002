create table sections(key text primary key, data jsonb not null);
create table roles(user_id uuid references auth.users on delete cascade, role text check(role in('admin','rep')), section_key text not null default '', primary key(user_id,section_key));
create table meta(id int primary key, ver int not null);
insert into meta values(1,1);
create function is_admin() returns boolean language sql security definer set search_path=public as
$$ select exists(select 1 from roles where user_id=auth.uid() and role='admin') $$;
create function can_edit(k text) returns boolean language sql security definer set search_path=public as
$$ select is_admin() or exists(select 1 from roles where user_id=auth.uid() and role='rep' and section_key=k) $$;
alter table sections enable row level security;
alter table roles enable row level security;
alter table meta enable row level security;
create policy "read" on sections for select using(true);
create policy "add" on sections for insert with check(can_edit(key));
create policy "change" on sections for update using(can_edit(key)) with check(can_edit(key));
create policy "read own" on roles for select using(user_id=auth.uid());
create policy "read ver" on meta for select using(true);
create function bump() returns trigger language plpgsql security definer set search_path=public as
$$ begin update meta set ver=ver+1 where id=1; return new; end $$;
create trigger bump after insert or update on sections for each row execute function bump();
create function set_rep(rep_email text, sec text) returns void language plpgsql security definer set search_path=public as
$$ declare u uuid; begin
if not is_admin() then raise exception 'not allowed'; end if;
if rep_email<>'' then
  select id into u from auth.users where lower(email)=lower(rep_email);
  if u is null then raise exception 'no user'; end if;
end if;
delete from roles where role='rep' and section_key=sec;
if u is not null then insert into roles values(u,'rep',sec) on conflict do nothing; end if;
end $$;

-- ممثلو الشعب برمز خاص
create extension if not exists pgcrypto with schema extensions;
create table rep_codes(section_key text primary key, name text not null, code_hash text not null);
alter table rep_codes enable row level security;
create function set_code(sec text, rep_name text, code text) returns void language plpgsql security definer set search_path=public,extensions as
$$ begin
if not is_admin() then raise exception 'not allowed'; end if;
delete from rep_codes where section_key=sec;
if rep_name<>'' then
  if length(code)<8 then raise exception 'short code'; end if;
  insert into rep_codes values(sec,rep_name,crypt(upper(code),gen_salt('bf')));
end if;
end $$;
create function check_code(sec text, code text) returns boolean language sql security definer set search_path=public,extensions as
$$ select exists(select 1 from rep_codes where section_key=sec and code_hash=crypt(check_code.code,code_hash)) $$;
create function rep_save(sec text, code text, new_data jsonb) returns boolean language plpgsql security definer set search_path=public,extensions as
$$ begin
if not check_code(sec,code) then return false; end if;
insert into sections values(sec,new_data) on conflict(key) do update set data=excluded.data;
return true;
end $$;

-- عرض رمز الممثل للمشرف (مربع PIN)
alter table rep_codes add column if not exists code text;
create or replace function set_code(sec text, rep_name text, code text) returns void language plpgsql security definer set search_path=public,extensions as
$$ begin
if not is_admin() then raise exception 'not allowed'; end if;
delete from rep_codes where section_key=sec;
if rep_name<>'' then
  if length(set_code.code)<8 then raise exception 'short code'; end if;
  insert into rep_codes(section_key,name,code_hash,code) values(sec,rep_name,crypt(upper(set_code.code),gen_salt('bf')),upper(set_code.code));
end if;
end $$;
create function get_code(sec text) returns text language sql security definer set search_path=public as
$$ select code from rep_codes where section_key=sec and is_admin() $$;

-- إصلاح التحقق من رمز الممثل (شغّله إن كنت قد شغّلت نسخة أقدم من هذا الملف)
create or replace function check_code(sec text, code text) returns boolean language sql security definer set search_path=public,extensions as
$$ select exists(select 1 from rep_codes where section_key=sec and code_hash=crypt(check_code.code,code_hash)) $$;

-- عدد المستخدمين (الأجهزة)
create table visitors(id uuid primary key);
alter table visitors enable row level security;
create function visit(vid uuid) returns bigint language sql security definer set search_path=public as
$$ insert into visitors values(vid) on conflict do nothing; select count(*) from visitors $$;
