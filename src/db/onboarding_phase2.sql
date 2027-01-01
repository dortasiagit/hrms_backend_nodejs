-- Onboarding Enhancement Phase 2 (FR-07, FR-08, FR-09, FR-10)
-- 1. Ensure current_address_map_link and optional overseas permanent address columns exist
-- 2. Create employee_employment_history for multi-row previous employment records (with RLS)

ALTER TABLE public.employee_details
  ADD COLUMN IF NOT EXISTS current_address_map_link text,
  ADD COLUMN IF NOT EXISTS overseas_address_line1 text,
  ADD COLUMN IF NOT EXISTS overseas_city text,
  ADD COLUMN IF NOT EXISTS overseas_state_province text,
  ADD COLUMN IF NOT EXISTS overseas_postal_code text,
  ADD COLUMN IF NOT EXISTS overseas_country text;

CREATE TABLE IF NOT EXISTS public.employee_employment_history (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  company_id uuid NOT NULL REFERENCES public.companies(id) ON DELETE CASCADE,
  employee_id text NOT NULL,
  employer_name text NOT NULL,
  designation text NOT NULL,
  industry text,
  country text NOT NULL,
  start_date date NOT NULL,
  end_date date,
  is_ongoing boolean NOT NULL DEFAULT false,
  responsibilities text,
  reason_for_leaving text,
  certificate_file_id text,
  certificate_file_name text,
  created_by uuid,
  created_at timestamptz NOT NULL DEFAULT NOW(),
  updated_at timestamptz NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_emp_history_company_employee
  ON public.employee_employment_history (company_id, employee_id, start_date DESC);

ALTER TABLE public.employee_employment_history ENABLE ROW LEVEL SECURITY;

-- Persist selected company per session for multi-company employee login & token refresh
ALTER TABLE public.user_sessions
  ADD COLUMN IF NOT EXISTS active_company_id uuid;
