import type { Metadata } from "next";
import { WorkspaceWorkbenchView } from "@/components/WorkspaceWorkbenchView";

export const metadata: Metadata = {
  title: "AI Security Workspace — GateGuard",
  description:
    "In-browser AI security workbench with Monaco Editor, diff viewer, BYOK AI patching, ZIP export, and GitHub PR automation.",
};

export default function WorkspacePage() {
  return <WorkspaceWorkbenchView />;
}