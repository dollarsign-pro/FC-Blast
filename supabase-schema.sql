CREATE TABLE IF NOT EXISTS public.touchline_profiles (
  id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  display_name varchar(32) NOT NULL CHECK (char_length(btrim(display_name)) BETWEEN 1 AND 32),
  formation varchar(24) NOT NULL CHECK (char_length(btrim(formation)) BETWEEN 1 AND 24),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.touchline_profile_contacts (
  user_id uuid PRIMARY KEY REFERENCES public.touchline_profiles (id) ON DELETE CASCADE,
  phone_number varchar(32) NOT NULL CHECK (
    char_length(btrim(phone_number)) BETWEEN 6 AND 32
    AND phone_number ~ '^[+]?[0-9][0-9 ()-]{5,30}$'
  ),
  is_public boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION public.touchline_set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS touchline_profiles_updated_at ON public.touchline_profiles;
CREATE TRIGGER touchline_profiles_updated_at
BEFORE UPDATE ON public.touchline_profiles
FOR EACH ROW EXECUTE FUNCTION public.touchline_set_updated_at();

DROP TRIGGER IF EXISTS touchline_profile_contacts_updated_at ON public.touchline_profile_contacts;
CREATE TRIGGER touchline_profile_contacts_updated_at
BEFORE UPDATE ON public.touchline_profile_contacts
FOR EACH ROW EXECUTE FUNCTION public.touchline_set_updated_at();

ALTER TABLE public.touchline_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.touchline_profile_contacts ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.touchline_profiles FROM anon, authenticated;
REVOKE ALL ON public.touchline_profile_contacts FROM anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.touchline_profiles TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.touchline_profile_contacts TO authenticated;

DROP POLICY IF EXISTS "Signed-in members can read profiles" ON public.touchline_profiles;
CREATE POLICY "Signed-in members can read profiles"
ON public.touchline_profiles
FOR SELECT TO authenticated
USING (true);

DROP POLICY IF EXISTS "Members can create their own profile" ON public.touchline_profiles;
CREATE POLICY "Members can create their own profile"
ON public.touchline_profiles
FOR INSERT TO authenticated
WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "Members can update their own profile" ON public.touchline_profiles;
CREATE POLICY "Members can update their own profile"
ON public.touchline_profiles
FOR UPDATE TO authenticated
USING (auth.uid() = id)
WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "Members can remove their own profile" ON public.touchline_profiles;
CREATE POLICY "Members can remove their own profile"
ON public.touchline_profiles
FOR DELETE TO authenticated
USING (auth.uid() = id);

DROP POLICY IF EXISTS "Members can read their own or opted-in contacts" ON public.touchline_profile_contacts;
CREATE POLICY "Members can read their own or opted-in contacts"
ON public.touchline_profile_contacts
FOR SELECT TO authenticated
USING (auth.uid() = user_id OR is_public);

DROP POLICY IF EXISTS "Members can add their own contact" ON public.touchline_profile_contacts;
CREATE POLICY "Members can add their own contact"
ON public.touchline_profile_contacts
FOR INSERT TO authenticated
WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Members can update their own contact" ON public.touchline_profile_contacts;
CREATE POLICY "Members can update their own contact"
ON public.touchline_profile_contacts
FOR UPDATE TO authenticated
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Members can remove their own contact" ON public.touchline_profile_contacts;
CREATE POLICY "Members can remove their own contact"
ON public.touchline_profile_contacts
FOR DELETE TO authenticated
USING (auth.uid() = user_id);

COMMENT ON TABLE public.touchline_profiles IS
  'Signed-in Touchline community profiles. Formation is visible to authenticated members.';
COMMENT ON TABLE public.touchline_profile_contacts IS
  'Phone numbers are readable by the owner and other authenticated members only when is_public is true.';
