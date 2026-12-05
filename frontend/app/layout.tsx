import type { Metadata } from "next";
import { Geist, Geist_Mono, Geologica, JetBrains_Mono } from "next/font/google";
import { ClerkProvider } from "@clerk/nextjs";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

const geologica = Geologica({
  variable: "--font-geologica",
  subsets: ["latin"],
  weight: ["400", "500", "600"],
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-jetbrains-mono",
  subsets: ["latin"],
  weight: ["400", "500"],
});

const SITE_URL = "https://remedi-kohl-seven.vercel.app";
const DESCRIPTION =
  "Eight agents audit your AWS account across 8 services, then fix what you approve and verify each fix held.";

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: "Remedi — AI AWS security scanning & auto-remediation",
  description: DESCRIPTION,
  openGraph: {
    title: "Remedi — AI AWS security scanning & auto-remediation",
    description: DESCRIPTION,
    url: SITE_URL,
    siteName: "Remedi",
    type: "website",
  },
  twitter: {
    card: "summary_large_image",
    title: "Remedi — AI AWS security scanning & auto-remediation",
    description: DESCRIPTION,
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <ClerkProvider publishableKey={process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY}>
      <html lang="en">
        <body
          className={`${geistSans.variable} ${geistMono.variable} ${geologica.variable} ${jetbrainsMono.variable} antialiased`}
        >
          {children}
        </body>
      </html>
    </ClerkProvider>
  );
}
