-- Onboarding Enhancement Phase 1 (FR-02, FR-04)
-- 1. Separate official Legal Name and Preferred Name on employee_details
-- 2. Enforce case-insensitive unique Employee IDs (employee_number) per company

ALTER TABLE public.employee_details
  ADD COLUMN IF NOT EXISTS legal_name text,
  ADD COLUMN IF NOT EXISTS preferred_name text;

CREATE UNIQUE INDEX IF NOT EXISTS uq_employee_details_company_emp_number
  ON public.employee_details (company_id, lower(btrim(employee_number)))
  WHERE employee_number IS NOT NULL AND btrim(employee_number) <> '';
