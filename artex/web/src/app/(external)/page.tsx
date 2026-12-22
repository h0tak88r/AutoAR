"use client";

import { useEffect } from "react";

import { useRouter } from "next/navigation";

// "/" opens the task list. A client-side move, because the static export has no server to redirect.
export default function Home() {
  const router = useRouter();
  useEffect(() => router.replace("/function/tasks/"), [router]);
  return null;
}
