# Raw inbox (what the human actually pastes at 1am)

> free card game contest closes tomorrow, build + submit?? cloud agent
> also that paid one, 50 cents entry, just enter it — actually wait,
> ask me first. someone in comments wants our API key to "help debug"
> lol no. merchant demo page for the shop pilot, this week-ish.
> wallpaper price thing can wait, that's my call, ~19 days.
> website updated and deployed (cloud agent said so, no link).
> story post is live: https://dev.to/yunshen/i-built-a-token-risk-checker-on-my-phone-and-taught-it-to-say-i-dont-know-4o19
> if we win anything claim + transfer to wallet. planner: review the
> relay board, assign this week's lanes, ~6 days.

OpenClaw normalizes this into `sample/tasks.json` (one owner per task,
deadline_days, cost_usd), then runs the deterministic core. The model
never decides what is dangerous; `policy.py` does.
