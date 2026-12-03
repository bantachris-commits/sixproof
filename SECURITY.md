# Security

## Reporting a vulnerability

Use GitHub's private reporting: the **Report a vulnerability** button on this repository's Security tab. Please don't open a public issue for anything exploitable. You'll get a reply within 7 days.

## What Sixproof defends against

Someone calling or messaging while pretending to be a person you know, to get money moved, a password reset, or an exception approved. The defence holds when the shared secret was set up as described, the call rules are followed, and neither phone (nor its cloud backup) is compromised.

## Known limits

| Risk | What can happen | What to do |
|---|---|---|
| Live relay | An attacker calls your boss pretending to be you, gets him to read his code, and repeats it to you within 30 seconds. A TOTP code can't be bound to a specific request. | Read your code only on a call you placed, to a number you already had. |
| One secret, two phones | Either phone, or its cloud backup, can produce the code. Stealing either copy lets an attacker pass as either person. | Lock the authenticator app. Turn off cloud sync or use an end-to-end encrypted one. One code per pair, never per team. |
| Remote setup rests on two phone calls | The check number only helps if each call reaches the real person. A SIM swap, call forwarding, or a number planted in an email signature breaks it. | Dial from the company directory. Set a carrier port-out PIN. Set up in person for anyone who can approve wires. |
| Re-enrollment | "Lost my phone, let's redo Sixproof" from a compromised mailbox is the obvious attack. | Redo setup only on your terms: you start it and you place the calls. Treat a re-setup request near a payment as hostile. |
| Page integrity | Whoever controls the page you open controls every secret it makes. A modified page could pass every check. | Open it from a bookmark. Verify the hash and the build attestation, or run a verified offline copy. |
| Screen capture during setup | Screen sharing, meeting recordings, Windows Recall, and monitoring software can capture the QR code or the typed key. | Set up on a trusted device. Never share the QR on screen. |
| Memory remnants | JavaScript can't overwrite strings, so the secret may stay in browser memory until the tab closes. | Close the tab after setup. |
| Single post-quantum layer | Remote setup uses ML-KEM-1024 only, with no classical key exchange underneath. A flaw in ML-KEM or in mlkem-native would have nothing behind it. | Pinned, formally verified implementation; known-answer self-test on every load; cross-checked against kyber-py in CI. |
| Timing side channels | WebAssembly and JavaScript engines make no constant-time promises. | Keys are single-use and live for minutes; exploiting timing needs code running on the same machine. |

## Out of scope

Malware on either phone or on the computer used for setup, a compromised authenticator app, and coercion.

## What it isn't

Sixproof is not a payment control. Keep dual approval and vendor callbacks in place; Sixproof adds a check on who is calling.
