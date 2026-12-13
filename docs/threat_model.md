# Threat model

| Attacker | Capability | Expected result |
|---|---|---|
| Passive observer | Sees the stego PNG | Sees an ordinary image (max change +-1 per value) |
| Steganalyst | Runs statistical tests | May suspect LSB use; still cannot read content |
| Key guesser | Wrong stego key / passwords | Garbage or `InvalidTag` |
| Active tamperer | Flips bytes or pixels | Detected by the GCM tag |
| Compressor | Re-saves as JPEG | Message lost (documented limitation) |

Out of scope: malware on the endpoints, weak passwords chosen by the user, side channels.
