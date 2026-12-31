-- Multi-site allocation & attendance | Phase 1 (DORT ASIA, 27 Dec 2026)

ALTER TABLE public.attendance_events
  ADD COLUMN IF NOT EXISTS gps_accuracy_m numeric,
  ADD COLUMN IF NOT EXISTS out_gps_accuracy_m numeric;

CREATE TABLE IF NOT EXISTS public.temporary_site_access_requests (
  id uuid PRIMARY KEY,
  company_id uuid NOT NULL REFERENCES public.companies(id) ON DELETE CASCADE,
  employee_id text NOT NULL,
  site_id uuid NOT NULL REFERENCES public.attendance_sites(id) ON DELETE CASCADE,
  work_date date NOT NULL,
  reason text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  reviewed_by uuid,
  reviewed_at timestamptz,
  review_note text,
  created_at timestamptz NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_temp_site_access_lookup
  ON public.temporary_site_access_requests (company_id, employee_id, site_id, work_date, status);

ALTER TABLE public.temporary_site_access_requests ENABLE ROW LEVEL SECURITY;
