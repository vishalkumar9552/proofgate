import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ProofGate Playground — AI Coding Agent Integrity Gate",
  description: "Interactive diff analyzer for ProofGate (Chainguard Checks Track 02 + Firedrill Side Track).",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
