# Terms: what the first draft said, what the paper says now

| Was | Now | Source |
|---|---|---|
| coin (of a switch) | control bit | switching networks; "random bit" in HoneyBadgerMPC (ePrint 2019/883) |
| post, posts | message, published share | standard |
| the close | input deadline | standard |
| sending less first; the rest; asks for the rest | optimistic reconstruction; remaining symbols; fallback | optimistic protocols with fallback |
| carriers | systematic positions | systematic Reed-Solomon encoding |
| majority opening / systematic opening | optimistic opening on n - t symbols / on the systematic symbols | |
| silent validators | validators that withhold their messages | standard |
| slot, mask | input slot, input mask | masked input (2019/883) |
| blame, named | cheater identification, identified | identifiable abort |
| board | broadcast channel (bulletin board) | standard |
| seal, pad channel | KEM encryption with a hash pad; non-committing channel | non-committing encryption |

## Terms the paper coins
- **relabelled butterfly pass**: a butterfly pass conjugated by a public random permutation (Section 3).
- **schedule P**: one relabelled pass followed by uniform matchings.
