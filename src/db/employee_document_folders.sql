CREATE TABLE IF NOT EXISTS public.employee_document_folders (
  id uuid PRIMARY KEY,
  company_id uuid NOT NULL,
  employee_id text NOT NULL,
  name varchar(80) NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_employee_document_folders_name
  ON public.employee_document_folders (company_id, employee_id, lower(name));
