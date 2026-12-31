ALTER TABLE public.employee_details
  ADD COLUMN IF NOT EXISTS state_or_province text;
