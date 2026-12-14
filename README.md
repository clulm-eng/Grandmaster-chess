# Grandmaster Chess

## Supabase setup

The SQL files in this repository are the maintained setup scripts. Run them in Supabase Dashboard → SQL Editor in this order when creating or rebuilding the database:

1. `username-uniqueness-setup.sql`
2. `secure-username-accounts-setup.sql`
3. `admin-access-setup.sql` (creates the Owner/Admin tables and seeds the designated Owner UID)
4. `owner-player-moderation-setup.sql`
5. `live-global-leaderboard-setup.sql`
6. `multiplayer-setup.sql`
7. `online-elo-setup.sql`
8. `friend-list-setup.sql`
9. `friend-duel-setup.sql`
10. `online-cosmetic-sync-setup.sql`
11. `owner-tools-setup.sql`

The multiplayer script expects the secure account, Owner/Admin, moderation, and public-profile functions from the earlier steps. The username registry now binds authenticated users to their real Auth UID and prevents guests from reserving verified account names. `owner-tools-setup.sql` installs the Owner tag and activity-log tools after the cosmetic profile columns exist. It also enforces one active room per player and expires a waiting room after five minutes offline, or a playing room after five minutes only when every player is offline. Abandoned rooms are excluded from Elo. Do not use older SQL copied from previous chats: older versions granted public room writes and allowed client-submitted Elo.

The current online result flow is the `finish-online-game` Supabase Edge Function in `supabase/functions/finish-online-game/index.ts`. It validates the complete legal move history before calling the service-role-only Elo function. The old client-callable Elo RPC is removed by the maintained Elo setup script.

If the database is already set up and working, do not rerun every setup script just for routine website updates. The current live database has already received the hardening migrations.
