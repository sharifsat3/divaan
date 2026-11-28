# divaan

Aggregate V2RAY configurations from Telegram channels and public GitHub aggregators.

Based on [Pasimand/v2ray-config-agg](https://github.com/Pasimand/v2ray-config-agg) (GPL-3.0).

## How to use

1. Install any v2ray client supporting subscriptions
2. Add one of these URLs as subscription:

   ```
   https://raw.githubusercontent.com/sharifsat3/divaan/main/config.txt
   ```

   or **divaan checked** - configs that passed a full Xray handshake +
   throughput test on our runner (dead and dial-but-no-data servers
   removed), sorted fastest-first:

   ```
   https://raw.githubusercontent.com/sharifsat3/divaan/main/config_checked.txt
   ```

3. Update the subscription in your client to get a fresh set of configs

## Notices

- Lists are rebuilt every 12 hours at 02:00 and 14:00 (+00:00 UTC)
- config.txt is capped at 600 configs; config_checked.txt contains only
  configs that dialed, handshaked and moved data during the last run
- Not all servers may respond, some might be outdated
