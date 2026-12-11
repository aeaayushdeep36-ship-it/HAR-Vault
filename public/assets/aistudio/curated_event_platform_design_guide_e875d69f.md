# Curated Event & Hackathon Platform: Design and Architecture Guide

## Executive Overview

Modern invite-only event and hackathon pages succeed by combining editorial visual restraint with conversion-focused utility. Rather than functioning as generic marketing brochures, high-performing event platforms behave as server-rendered web applications that balance three priorities: immediate visual clarity above the fold, scannable structured logistics, and selective access control that builds credibility and exclusivity.

This guide breaks down the reusable design patterns, information architecture, technical stack, data model, and implementation roadmap required to build a similar dark-mode event platform from scratch.

## Visual Design System & Aesthetic Principles

### Surface Hierarchy and Color Strategy

A dark-mode editorial palette creates focus and lets event artwork carry the visual weight without cluttering the interface.

| Token Role | Recommended Value | Usage |
| :--- | :--- | :--- |
| **Primary Canvas** | `#060606` to `#0A0A0A` | Page background to establish high contrast and frame poster artwork |
| **Elevated Surface** | `#141414` to `#171717` | Metadata cards, registration containers, host profiles, and review cards |
| **Subtle Border** | `rgba(255, 255, 255, 0.08–0.12)` | Hairline `1px` dividers that separate cards without heavy shadows |
| **Primary Text** | `#F5F5F5` | Headlines, key dates, and primary body copy (WCAG AAA contrast) |
| **Secondary Text** | `#9CA3AF` | Metadata labels, timestamps, roles, and supporting descriptions |
| **Accent / CTA** | High-contrast white or single brand hue | Reserved strictly for the primary registration button and active states |

### Typography Pairing

Pairing an expressive display typeface with a neutral geometric sans-serif gives the page editorial authority while keeping dense schedules readable:

- **Display Headings:** A characterful neo-grotesque or contemporary grotesque (such as *Bricolage Grotesque* or *Space Grotesk*) for the event title and major section headers.
- **UI & Body Copy:** A highly legible geometric sans-serif (such as *Inter* or *Outfit*) for dates, cards, badges, and long-form descriptions.
- **Editorial Accents (Optional):** A refined serif (such as *Crimson Pro* or *Newsreader*) used sparingly for pull quotes, sub-headers, or brand statements.
- **Performance Practice:** Preload critical `.woff2` font subsets in the document `<head>` with `font-display: swap` to eliminate layout shift.

## Page Anatomy & Information Architecture

A conversion-optimized event page follows a predictable top-to-bottom rhythm, typically organized into a **two-column asymmetric layout on desktop** (sticky visual/action rail paired with a scrollable editorial column) that collapses cleanly into a single vertical flow on mobile.

### 1. Minimal Navigation Chrome
- Keep the top bar stripped down to a simple breadcrumb trail (`Events / Event Title`) and a single authentication button (`Sign in`).
- Avoid multi-level marketing menus that distract visitors from the primary registration action.

### 2. High-Signal Hero & Metadata Strip
- **Vertical Poster Artwork:** A prominent 3:4 portrait poster serves as the visual anchor and provides the single pop of color on an otherwise monochrome canvas.
- **Host Avatar Stack:** Overlapping circular avatars immediately establish human accountability behind the event.
- **Primary Conversion Card:** Clearly states the access model (open, invite-only, or application-reviewed) directly above a full-width primary action button.
- **Structured Utility Cards:** Compact icon-backed blocks surface the four essential facts at a glance:
  1. **Calendar Tile:** Month/day badge paired with full weekday, date, start/end time, and explicit timezone.
  2. **Region Indicator:** City and state paired with a subtle local landmark icon.
  3. **Attendee Directory Teaser:** Shows either a social preview of confirmed guests or a locked state prompting registration.
  4. **Quick Share Control:** One-click copy-link button with instant visual confirmation.

### 3. Co-Branding & Partner Strip
- Place a compact partner attribution bar directly below the hero metadata (`Presented by` / `Powered by`) with monochrome or balanced logos. This transfers institutional credibility before the reader dives into event details.

### 4. Scannable Editorial Content Blocks
- Break long descriptions into distinct, modular sections anchored by subtle icons or typographic headers:
  - **Concise Hook:** A 2–3 sentence summary covering format, duration, capacity, and core value proposition.
  - **Structured Tracks or Agenda:** Numbered, scannable items with bold lead-ins and concise one-line scopes.
  - **Incentives & Outcomes:** Dedicated blocks highlighting prizes, mentorship, hiring pathways, or tangible takeaways.
  - **Audience Qualification:** Collapsible detail text (`Read more`) paired with quick-scan role chips (e.g., engineering leads, domain specialists, founders) so visitors can self-qualify in seconds.
  - **Logistics Snapshot ("Things to Know"):** Three concise icon cards summarizing seat limits, format duration, and key perks.

### 5. Privacy-Preserving Location Disclosure
- For curated or private in-person events, display only the **neighborhood and city** publicly.
- Explicitly note that the full street address and entry instructions unlock automatically once a registration is approved. This protects venue security while reducing uninvited walk-ins.

### 6. Host Credibility & Social Proof Engine
- **Host Profile Cards:** Distinguish between guest/partner hosts (title and organization) and recurring community organizers (augmented with verified reputation metrics such as average rating, review count, total events hosted, and member tenure).
- **Verified Past-Event Reviews:** Display a grid or carousel of short attendee testimonials tied to specific past sessions, including the reviewer's name, job title, company, and month/year, with an expandable toggle for full history.
- **Organization Footer:** Close with a concise community overview and a clean logo grid of recognizable organizations represented in the network.

## Technical Architecture & Stack Recommendations

### Core Runtime & Rendering
- **Server-Side Rendering (SSR) at the Edge:** Render dynamic event routes (`/events/[slug]`) on the server so search engines and social crawlers receive complete metadata immediately, while edge caching (via Cloudflare or Vercel) keeps latency low across regions.
- **Component & Styling Layer:** Combine **Next.js (App Router)** with **Tailwind CSS** and headless accessible primitives (**Radix UI / shadcn/ui** or **MUI**) for modals, accordions, and responsive layouts.
- **Media Optimization:** Serve posters and profile avatars through an image optimization CDN that generates responsive `srcSet` sizes (`WebP`/`AVIF`) on the fly.

### Dynamic Social Preview (OG) Generation
- High-growth event pages rely heavily on WhatsApp, LinkedIn, and X sharing.
- Implement a dedicated `/api/og` endpoint (using `next/og` / Satori) that dynamically composites each event's title, date, city, and poster into a crisp `1200×630` Open Graph image.

### Gated Access & Payment Flows
- **Server-Enforced Privacy:** Never ship locked data (exact venue coordinates, attendee emails, or full guest lists) in the client payload and hide it with CSS. Enforce visibility rules in the server loader or API route based on the user's authenticated session and approval status.
- **Flexible Checkout:** Integrate a regional or global payment gateway (**Razorpay** for India/INR or **Stripe** globally) that supports free RSVPs, paid tickets, and member vs. non-member pricing tiers.

## Core Data Model

A reusable multi-event platform requires five normalized entities:

| Entity | Key Fields | Purpose |
| :--- | :--- | :--- |
| **`events`** | `id`, `slug`, `title`, `description`, `poster_url`, `start_at`, `end_at`, `timezone`, `city`, `neighborhood`, `exact_address`, `access_mode`, `approval_required`, `max_attendees`, `price`, `member_price`, `status` | Drives the event page, capacity enforcement, and conditional venue visibility |
| **`hosts`** | `id`, `name`, `role`, `organization`, `avatar_url`, `member_since`, `is_partner` | Stores reusable profiles for recurring organizers and guest speakers |
| **`event_hosts`** | `event_id`, `host_id`, `host_type` (`primary`, `co_host`, `partner`) | Maps multiple hosts and partner organizations to a single event |
| **`registrations`** | `id`, `event_id`, `user_id`, `status` (`pending`, `approved`, `rejected`, `waitlisted`), `answers_json`, `payment_id`, `created_at` | Tracks applications, manual curation decisions, and ticket state |
| **`reviews`** | `id`, `event_id`, `host_id`, `reviewer_name`, `reviewer_role`, `reviewer_org`, `rating`, `comment`, `created_at` | Powers host reputation badges and verified social proof carousels |

## Build Path Comparison

Choose your implementation approach based on whether you need a one-off event page or a repeatable platform:

| Build Approach | Recommended Stack | Estimated Effort | Best Fit |
| :--- | :--- | :--- | :--- |
| **No-Code Launch** | Hosted event platforms (e.g., Luma) or Framer + embedded form | 1–2 hours | Launching a single event immediately with built-in RSVPs and calendar invites |
| **Custom Single-Event Site** | Next.js or Astro + Tailwind CSS + Resend (email) + Form backend | 1–2 days | Flagship event requiring bespoke branding, custom animations, and full layout control |
| **Full Multi-Event Platform** | Next.js (App Router) + Tailwind + shadcn/ui + PostgreSQL/Supabase (or Cloudflare D1) + Razorpay/Stripe + `next/og` | 1–2 weeks | Communities or organizations hosting recurring curated events with host profiles, review systems, and approval queues |

## Step-by-Step Implementation Roadmap

1. **Establish the Dark-Mode Design System:** Configure CSS custom properties and Tailwind theme tokens for near-black backgrounds, elevated card surfaces, hairline borders, and your display/body font pairing.
2. **Build the Responsive Event Layout:** Create the `/events/[slug]` route with a two-column desktop grid (sticky media/CTA column + scrollable details column) and modular components for date/city cards, partner badges, tracks, and collapsible audience sections.
3. **Provision the Database & Auth Layer:** Set up PostgreSQL (Supabase/Neon) or Cloudflare D1 with the five-table schema above, and add frictionless authentication (magic links or Google OAuth) so attendees can sign in without password fatigue.
4. **Implement Server-Side Access Gating:** In your server data loader, check the active user's registration record. Return `exact_address` and the `attendees` array only when `registration.status === 'approved'`; return neighborhood-only text and a locked prompt for all other states.
5. **Wire Application, Approval, and Payment Flows:** Build a registration modal supporting custom screening questions. Route paid events through Razorpay or Stripe webhooks, and create a lightweight host dashboard to approve/reject pending applicants and automatically dispatch confirmation emails with `.ics` calendar attachments.
6. **Add Host Reputation & Review Aggregation:** Compute average ratings, total review counts, and hosted-event tallies dynamically from the `reviews` and `event_hosts` tables to render trust badges on host cards.
7. **Ship Dynamic OG Cards & Edge Deployment:** Add a `/api/og` route for automatic `1200×630` social share previews, verify mobile ergonomics and contrast ratios, and deploy behind an edge CDN.
