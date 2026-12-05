import { getWorkspaceSession } from "@/lib/supabase/server";
import { SentinelConsole } from "@/components/sentinel/console";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  const session = await getWorkspaceSession();
  return <SentinelConsole initialAuthenticated={Boolean(session)} />;
}
