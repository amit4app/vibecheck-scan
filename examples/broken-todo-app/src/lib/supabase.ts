import { createClient } from "@supabase/supabase-js";

// fake key for the demo: the service role key bypasses every security rule
export const supabase = createClient(
  "https://brokentododemo.supabase.co",
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImJyb2tlbnRvZG9kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc2NzIyNTYwMCwiZXhwIjoyMDgyNzU4NDAwfQ.ZGVtby1zaWduYXR1cmUtbm90LXZhbGlk",
);
