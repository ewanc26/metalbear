# OAuth scopes and the transitional scopes

The [2027 roadmap](https://atproto.com/blog/atproto-roadmap-2027) says the
`transition:*` scopes should be phased out, without giving a date. MetalBear
moves in stages, each waiting for its trigger. None of them has been reached.

## What an app needs today

A grant does what its scopes say (see the README). `atproto` alone signs the
account in and lets the app read the account's session and status, nothing
more.

Most refusals reach the app as `401 AuthenticationRequired`, which some apps
show as a signed-out session. The server log has the reason:

```
authenticate: OAuth scope denied did=<account> nsid=<method>
```

A refused file type, `atproto-proxy` destination or video upload answers
`403 ScopeMissingError` instead. Either way, check which scopes the app asked
for on the account page's list of authorised apps. It has to request the
permissions it uses, or `transition:generic`.

## Stages

| Stage | Change | Trigger |
| --- | --- | --- |
| 1 | Stop advertising `transition:*` in `scopes_supported` | Upstream gives a date, or the reference PDS stops advertising them |
| 2 | Refuse `transition:*` in new pushed authorisation requests | Stage 1 has been in a release for one release cycle, with notes for operators |
| 3 | Decide what happens to existing sessions | Before stage 2 ships |

Not advertising a scope doesn't stop a client asking for it, so stage 2 needs
an explicit refusal.

## Existing sessions

Stored scopes are kept, and refreshing a session keeps them. They are read
with the rules of the server version that handles the request. A refresh token
is renewed each time it's used, so old grants don't expire on their own: stage
3 has to choose between asking people to approve again and a cut-off date.
Until then, nothing about existing sessions changes at stages 1 and 2.

## Operator notes by stage

- **1:** nothing to do. Apps already asking for transitional scopes keep
  working.
- **2:** an app that still asks for `transition:*` fails to sign in. It needs
  updating to ask for granular scopes.
- **3:** depends on the decision; it will be written here first.

## Not yet covered by granular scopes

- Permission sets (`include:`) aren't resolved.
- A request for a method MetalBear forwards without handling it itself is
  forwarded without the account's authorisation when the client uses OAuth.
- `getFeed` isn't checked against the feed generator's own audience.
