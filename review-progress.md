# Review progress: uncommitted changes

Status key: APPROVED (keep as is), MODIFY (change requested), PENDING (not yet decided).

| # | Change | File / location | Requested by user? | Decision |
|---|--------|-----------------|--------------------|----------|
| 1 | Party Ledger allocation order: sale date, then entry time (replaces due-date-first) | dhaaga-manager.html `partyLedgerRows`, `partyEntryChronology`; server.js `partySaleFifoAppliedDb` | Yes | APPROVED, keep as is |
| 2 | Same ordering in `partySalePaymentDates` | dhaaga-manager.html | Yes (part of #1) | APPROVED, keep as is |
| 3 | Combined statement: same-day rows ordered by entry time (old "bill before receipt" rule removed) | dhaaga-manager.html `partyCombinedStatement` | PENDING | MODIFY: old rule restored (same day, bill before receipt, then updatedAt) |
| 4 | `created_at` columns on `sales` and `receipts` | schema.sql | Yes | APPROVED, keep as is |
| 5 | Migration adds `created_at`, backfills old rows | server.js `ensureSchema` | Yes (migration itself) | MODIFY: backfill now from `date` (approved by user). Code changed, syntax checked. Existing rows NOT corrected yet (see below) |
| 6 | Comment in server.js describing `updated_at` / `created_at` | server.js `ensureSchema` | Yes (the comment change) | MODIFY: comment corrected to say old rows use business date, not "immutable" for all rows (keep the code as is) |
| 7 | `createdAt` mapped in `mapSale` and `mapReceipt` | server.js | Not stated | APPROVED, keep as is (user: keep, removing it would break the #1 ordering) |
| 8 | `/api/state` accepts `createdAt` from client payload | server.js `/api/state` | Not stated | MODIFY (user approved suggestion): stored created_at is read before the delete and kept for existing ids; payload createdAt or now() only for new ids. `node --check` passes. Not run against DB yet |
| 9 | `partySaleFifoAppliedDb` ordering | server.js | Covered by #1 | APPROVED with #1 |
| 10 | Cheque bank combo with hardcoded "Meezan Bank" and "UBL Bank" | dhaaga-manager.html `wireChequeEntrySection` | Not stated | MODIFY (user approved suggestion): hardcoded names removed; suggestions come only from bank names already on cheques. Placeholder text left as is |

## Decisions log

- Item 1 (and 2, 9): user confirmed they requested this change. Keep as is. Server and frontend ordering must stay identical.
- Item 5 data check (read-only SELECT, nothing changed in the DB): 19 same-day groups across 2 tenants (MA Traders 13, Bismillah Traders 6; Mashahallah Traders has no sales). 10 groups (22 entries) have every entry's created_at equal to 2026-11-07 13:42:58 UTC, the moment the migration ran, so the existing updated_at backfill gave them identical timestamps and their order falls back to random id. Backfill decision still pending.
- Item 5: user approved backfill from `date`. server.js changed (`COALESCE(date::timestamptz, now())`, comment updated). `node --check` passes. Caveat: the migration only fills rows where created_at IS NULL, so the rows already backfilled from updated_at (the 10 same-day groups listed above) keep their old value until a one-time data correction is approved and run.
- One-time data correction: user approved "2nd way" (only the 10 listed groups). Ran per tenant in a transaction with exact row-count checks: 22 rows updated (MA Traders 9, Bismillah Traders 13); created_at set to the date's start; updated_at untouched. Verified by re-query. 3 other rows still carry the migration timestamp (Kabil Hosiery 14 Oct sale, Lahore (Shahbaz) 7 Nov receipt, Shahbaz Self 7 Nov receipt); they are not in the approved list and were left as is.
- Investigation (read-only, nothing changed): Bismillah Traders purchase 2e2c8314 (19 Nov, cash, 801,360) has funding_transfer_ids pointing to transfer 8cbeac51 (1,360 from bankMeezan2780, note "Auto-transfer to cover a shortfall"). Transfer and purchase were written in the same save (19:35:52). This came from the purchase form's inline "Cover Shortfall From" flow (not a popup). Server has no assertFundsAvailable on POST/PATCH /api/purchases for cash, so the purchase was not blocked. Browser cash figure at save was ~800,000 vs server data ~300,000 (unexplained 500,000 gap). Balance and shortfall calculations do not use dates.
- Funds check for cash purchases (user approved): `POST /api/purchases` now calls `assertFundsAvailable` for cash, non-staged purchases. `PATCH /api/purchases/:id` checks the new amount and gives back the old purchase's own effect when it drew from the same account. Both return 400 with INSUFFICIENT_FUNDS message. `node --check` passes; server restarted and responds 200. Not yet tested with a real blocked purchase (would write data).
- Item 4: user confirmed they requested the `created_at` columns. Keep as is.
- Item 3: user asked to take back the old rule. Restored the original same-day block in `partyCombinedStatement` (bill before receipt, then updatedAt). Not yet committed.
