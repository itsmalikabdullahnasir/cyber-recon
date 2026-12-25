import { redirect } from "next/navigation";
import type { ReactNode } from "react";
import { signOut } from "@/app/actions";
import { AppRail } from "@/components/shell/AppRail";
import { MobileDock } from "@/components/shell/MobileDock";
import { TopBar } from "@/components/shell/TopBar";
import { createClient } from "@/lib/supabase/server";
import { getUser } from "@/lib/supabase/user";

/** The frame around every signed-in page. Pages still check the user themselves. */
export default async function AppLayout({ children }: { children: ReactNode }) {
  const [user, role] = await Promise.all([getUser(), createClient().then((supabase) => supabase.rpc("recon_role"))]);
  if (!user) redirect("/login");

  // The database shows these accounts nothing, so say why instead of an empty app.
  if (!role.error && role.data === null) {
    return (
      <main className="flex min-h-dvh items-center justify-center p-4">
        <section className="card max-w-md px-6 py-12 text-center">
          <h1 className="card-title">You are not on the team yet</h1>
          <p className="mt-2 text-sm text-muted [overflow-wrap:anywhere]">
            You are signed in as {user.email}. Ask an admin to give this account a role on the Team page, then reload.
          </p>
          <form action={signOut} className="mt-6"><button type="submit" className="btn">Sign out</button></form>
        </section>
      </main>
    );
  }

  return (
    <>
      <a href="#content" className="btn btn-accent sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60]">
        Skip to content
      </a>
      <AppRail />
      <div className="md:pl-[88px] xl:pl-[224px]">
        <div className="mx-auto w-full max-w-[1400px] px-4 pb-32 pt-4 md:px-6 md:pb-10 md:pt-7">
          <TopBar userEmail={user.email ?? ""} />
          <main id="content" className="mt-6 min-w-0">{children}</main>
        </div>
      </div>
      <MobileDock />
    </>
  );
}
