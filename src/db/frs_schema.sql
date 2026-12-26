-- ============================================================================
-- Xentra People HRMS — FRS v1.0: 01 Employee Onboarding & Master Data (SG)
-- Idempotent PostgreSQL migration; preserves all existing tables and data.
-- ============================================================================

-- 1. Extend employee_roster with onboarding lifecycle & verification fields
ALTER TABLE public.employee_roster
  ADD COLUMN IF NOT EXISTS onboarding_state TEXT NOT NULL DEFAULT 'active',
  ADD COLUMN IF NOT EXISTS scheduled_start_date DATE,
  ADD COLUMN IF NOT EXISTS last_working_date DATE,
  ADD COLUMN IF NOT EXISTS separation_reason TEXT,
  ADD COLUMN IF NOT EXISTS bank_verification_status TEXT NOT NULL DEFAULT 'pending',
  ADD COLUMN IF NOT EXISTS bank_verified_by UUID,
  ADD COLUMN IF NOT EXISTS bank_verified_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS idempotency_key TEXT,
  ADD COLUMN IF NOT EXISTS approved_by UUID,
  ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS activated_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS rehire_count INT NOT NULL DEFAULT 0;

CREATE UNIQUE INDEX IF NOT EXISTS idx_roster_company_idem
  ON public.employee_roster (company_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

-- 2. Effective-dated columns on existing allowances & deductions tables
ALTER TABLE public.employee_allowances
  ADD COLUMN IF NOT EXISTS effective_from DATE,
  ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;

ALTER TABLE public.employee_deductions
  ADD COLUMN IF NOT EXISTS effective_from DATE,
  ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;

-- 3. Configurable effective-dated statutory rate tables (NO hardcoded rates in code!)
CREATE TABLE IF NOT EXISTS public.statutory_rate_tables (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  jurisdiction TEXT NOT NULL DEFAULT 'SG',
  rule_type TEXT NOT NULL CHECK (rule_type IN ('CPF', 'SDL', 'SHG')),
  residency_class TEXT NOT NULL DEFAULT 'ALL',   -- Citizen | PR_Y1 | PR_Y2 | PR_Y3_PLUS | ALL
  pr_arrangement TEXT NOT NULL DEFAULT 'FULL',   -- FULL | GRADUATED
  min_age INT NOT NULL DEFAULT 0,
  max_age INT NOT NULL DEFAULT 150,
  wage_ceiling NUMERIC(12,2),                    -- e.g. OW ceiling configured by HR/admin
  employee_rate NUMERIC(8,5) NOT NULL DEFAULT 0, -- decimal e.g. 0.20 = 20%
  employer_rate NUMERIC(8,5) NOT NULL DEFAULT 0, -- decimal e.g. 0.17 = 17%
  flat_amount NUMERIC(12,2),                     -- optional flat amount (e.g. SHG / min SDL)
  effective_from DATE NOT NULL,
  effective_to DATE,
  source_note TEXT,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_stat_rates_lookup
  ON public.statutory_rate_tables (company_id, rule_type, is_active, effective_from DESC);

-- 4. Effective-dated residency, pass, CPF & levy history (FR-01)
CREATE TABLE IF NOT EXISTS public.employee_residency_history (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  residency_status TEXT NOT NULL,                -- Singapore Citizen | Singapore PR | Foreign Employee
  nationality TEXT,
  work_pass_type TEXT,                           -- EP | S Pass | Work Permit | DP | LTVP | None
  work_pass_number_masked TEXT,
  pr_effective_date DATE,
  cpf_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  cpf_arrangement TEXT,                          -- FULL | GRADUATED | NONE
  levy_liable BOOLEAN NOT NULL DEFAULT FALSE,
  levy_amount_sgd NUMERIC(10,2),
  effective_from DATE NOT NULL,
  effective_to DATE,
  change_reason TEXT,
  recorded_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_residency_hist_emp
  ON public.employee_residency_history (company_id, employee_id, effective_from DESC);

-- 5. Immutable employee lifecycle events (FR-03, FR-10)
CREATE TABLE IF NOT EXISTS public.employee_lifecycle_events (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  event_type TEXT NOT NULL, -- draft_saved|activated|scheduled|transferred|residency_changed|salary_revised|bank_verified|separated|rehired
  effective_date DATE,
  old_snapshot JSONB,
  new_snapshot JSONB,
  reason TEXT,
  actor_user_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_lifecycle_events_emp
  ON public.employee_lifecycle_events (company_id, employee_id, created_at DESC);

-- 6. Repeatable compliance, qualification & document records (FR-07 / FR-08)
CREATE TABLE IF NOT EXISTS public.employee_compliance_records (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  record_category TEXT NOT NULL CHECK (record_category IN (
    'education', 'experience', 'certificate', 'medical_fitness',
    'insurance', 'security_bond', 'identity_file', 'employment_doc', 'other_evidence'
  )),
  title TEXT NOT NULL,
  issuer_or_provider TEXT,
  reference_number TEXT,
  status TEXT DEFAULT 'valid',
  issue_date DATE,
  expiry_date DATE,
  reminder_days_before INT NOT NULL DEFAULT 60,
  version INT NOT NULL DEFAULT 1,
  private_file_id UUID,
  notes TEXT,
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_compliance_emp
  ON public.employee_compliance_records (company_id, employee_id, expiry_date);

-- 7. Optional project allocation (AC-08: never blocks employee activation)
CREATE TABLE IF NOT EXISTS public.employee_project_allocations (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  employee_id TEXT NOT NULL,
  client_name TEXT,
  project_code TEXT NOT NULL,
  allocation_pct NUMERIC(5,2) NOT NULL DEFAULT 100,
  billing_rate NUMERIC(12,2),
  effective_from DATE NOT NULL DEFAULT CURRENT_DATE,
  effective_to DATE,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_by UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. Private file access audit log (FR-07 / FR-08 / PDPC)
CREATE TABLE IF NOT EXISTS public.private_file_access_logs (
  id UUID PRIMARY KEY,
  company_id UUID NOT NULL,
  private_file_id UUID NOT NULL,
  actor_user_id UUID,
  action TEXT NOT NULL DEFAULT 'download',
  ip_address TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. Extend payroll_items for exact FRS p.5 calculation contract (AC-07)
ALTER TABLE public.payroll_items
  ADD COLUMN IF NOT EXISTS gross_earnings NUMERIC(12,2) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS employee_cpf NUMERIC(12,2) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS foreign_worker_levy NUMERIC(12,2) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS shg_deduction NUMERIC(12,2) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS employer_payroll_cost NUMERIC(12,2) NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS statutory_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS salary_version_date DATE,
  ADD COLUMN IF NOT EXISTS residency_snapshot TEXT;

-- 10. Configurable company onboarding & reminder policy
CREATE TABLE IF NOT EXISTS public.company_hr_policies (
  company_id UUID PRIMARY KEY,
  jurisdiction TEXT NOT NULL DEFAULT 'SG',
  default_reminder_days INT[] NOT NULL DEFAULT ARRAY[90, 60, 30, 7],
  doc_retention_years INT NOT NULL DEFAULT 5,
  rounding_mode TEXT NOT NULL DEFAULT 'HALF_UP',
  require_bank_before_payment BOOLEAN NOT NULL DEFAULT TRUE,
  updated_by UUID,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
