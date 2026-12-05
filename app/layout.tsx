import type { Metadata, Viewport } from "next";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import "./globals.css";

export const metadata: Metadata = {
  title: "Project Sentinel · Autonomous Operations Intelligence",
  description:
    "AI-powered autonomous SRE platform for real-time anomaly detection, incident correlation, Gemini root-cause investigation, controlled self-healing remediation, and recovery verification.",
};

export const viewport: Viewport = {
  themeColor: "#0e0f13",
  colorScheme: "dark",
};

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`dark bg-background ${GeistSans.variable} ${GeistMono.variable}`}
    >
      <body className="font-sans antialiased">{children}</body>
    </html>
  );
}
