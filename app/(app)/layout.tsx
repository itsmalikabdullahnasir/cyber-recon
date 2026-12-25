import { redirect } from "next/navigation";
import type { ReactNode } from "react";
import { AppRail } from "@/components/shell/AppRail";
import { MobileDock } from "@/components/shell/MobileDock";
import { TopBar } from "@/components/shell/TopBar";
import { getUser } from "@/lib/supabase/user";

/** The frame around every signed-in page. Pages still check the user themselves. */
export default async function AppLayout({ children }: { children: ReactNode }) {
  const user = await getUser();
  if (!user) redirect("/login");

  return (
    <>
      <a href="#content" className="btn btn-accent sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60]">
        Skip to content
      </a>
      <AppRail />
      <div className="mx-auto w-full max-w-[1480px] px-4 pb-32 pt-4 md:pb-10 md:pl-[112px] md:pr-6 md:pt-7">
        <TopBar userEmail={user.email ?? ""} />
        <main id="content" className="mt-6 min-w-0">{children}</main>
      </div>
      <MobileDock />
    </>
  );
}
