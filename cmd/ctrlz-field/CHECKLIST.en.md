# Phone and client checklist (ctrlz-field)

English twin of `CHECKLIST.fa.md`. The owner reads the Persian file; keep the two the same.

This file covers what `ctrlz-field` cannot do itself: phones and operating systems. Do each item on the same line the tool was run on (same operator, same SIM or modem) and write the result in the tables here.

Make one copy of this file per line and write at the top: operator, line type (SIM, ADSL or fibre), city, date and time.

Send us the addresses and names of the test Endpoint in chat, not in this file. Write results only.

## Before you start

1. The test Endpoint exists in the panel, and you have its host names (DoH, DoT, DoQ) and the two node addresses, primary and fallback.
2. Open the Endpoint's IP claim link from this line, on this device, in a browser (D82). Plain DNS on `DNS_IP` answers only a claimed source and returns `REFUSED` to the rest. `REFUSED` means "this line is not claimed", not "blocked". The tool reports it as `unclaimed`.
3. Run `ctrlz-field` on the laptop of this line and keep its JSON file. At each `MARK` line the tool prints, read the time out to us, so that we read the node counters over SSH or hold the primary.

## 1. Android: Private DNS with Default Block (T-417)

1. In the phone settings set Private DNS to "provider hostname" and enter the DoT name.
2. On the test Endpoint set the default to Block (only allowed domains open).
3. Open an allowed site in Chrome. It must open.
4. Open a site that is not allowed. It must stay closed or show the block page, and the phone must not fall back to plaintext DNS.
5. Turn airplane mode on and off and open the allowed site again.
6. Write the time between "we held the primary" and "the allowed site opened again" (T-543).

Result: ........ seconds. Did the phone send plaintext queries in that time? (expected: no): ........

## 2. iPhone: Apple profile with and without ServerAddresses (T-543)

1. Install the profile once with `ServerAddresses` (both addresses, primary first).
2. Browse for a few minutes. Ask us to read the query count of this Endpoint on both nodes: if queries are spread over both, iOS uses both addresses at the same time.
3. Remove the profile, install the one without `ServerAddresses`, and repeat.
4. For each version, we hold the primary at the `hold_primary` mark. Write the time until sites open again.
5. Try each version once on Wi-Fi and once on the SIM.

Result: does it spread? yes / no. Failover time with ServerAddresses: ........ s, without: ........ s.

If iOS spreads over both addresses, the Apple profile drops `ServerAddresses` (D2).

## 3. Chrome: Secure DNS

1. Turn on Secure DNS in Chrome with a custom provider and give the DoH address.
2. Open an allowed and a blocked site.
3. At `hold_primary` we hold the primary. Write the time until the allowed site opens, and whether Chrome fell back to plaintext DNS.

Result: ........ s. Fallback to plaintext DNS: yes / no.

## 4. Setup verification with the browser's own secure DNS (T-418)

This checks that the panel's setup verification tells the truth when the browser does its own encrypted DNS instead of the system's. The page makes the browser fetch `https://<label>.verify.<zone>/v` with a fresh random label every 3 seconds for at most 2 minutes. Its states are: pending, partial (the label reached a node, but not through this Endpoint's resolver identity), success (two probes in a row seen through this Endpoint) and timeout. When the verification is hidden, the page shows the manual `dig` check instead; write that down.

This section needs the public certificate that covers `verify.<zone>` to be uploaded first. If the page shows the manual `dig` check instead of the verification, write that down and stop this section: the six cases cannot pass until it is uploaded, so tell us and we will not count the run as a failure.

Do each case below once on the test Endpoint, with Plain DNS off on the device so only encrypted DNS can identify it. For every case write what the page shows after the 2 minutes, in the words of the page, and the protocol its success text names (for example "over DoH"), when it shows success. The nodes keep no count of verify queries per Endpoint or per label, by design (a node never learns which Endpoint a label belongs to), so there is nothing to read from the node side and nothing to ask us for. Never read a label out to us: it is a throwaway value and we do not need it.

1. Android Chrome, Secure DNS on with the custom provider (the DoH address of the Endpoint). Open the panel setup verification for the Endpoint and press the check.
2. Android Chrome, Secure DNS off and the system Private DNS set to the Endpoint's DoT name. Same check (the browser follows the system here).
3. Android Chrome, Secure DNS on with another provider (not ours) while the system Private DNS is ours. Same check. The page must not say success, because the browser goes around us; partial is the expected state.
4. iPhone Safari with the Apple profile installed (DoH). Same check.
5. iPhone with a browser whose own secure DNS is on (Chrome or Firefox for iOS) and the profile installed. Same check, and write which setting of the browser was on.
6. iPhone with the browser's own secure DNS on another provider and the profile removed. The page must not say success.

| Case | Page shows after 2 minutes | Protocol named by the success text | Notes |
|---|---|---|---|
| 1. Android Chrome, own DoH to us | | | |
| 2. Android, system DoT, Chrome secure DNS off | | | |
| 3. Android, Chrome DoH to another provider | | | |
| 4. iPhone Safari, profile | | | |
| 5. iPhone, browser secure DNS on, profile | | | |
| 6. iPhone, browser secure DNS on another provider, no profile | | | |

Passes when the page shows success in cases 1, 2, 4 and 5, shows no success in cases 3 and 6. Any other result: write the browser and its version.

## 5. Block page, with and without the root

For each system open a blocked domain over `http://` and a blocked domain over `https://`, once before installing the Ctrl Z root certificate and once after.

| System | http, no root | https, no root | http, root | https, root |
|---|---|---|---|---|
| Android | | | | |
| iOS (and enable full trust in certificate settings) | | | | |
| Windows | | | | |
| macOS | | | | |
| Linux (Firefox and Chrome) | | | | |

In each cell write: page opened, certificate warning, or nothing opened. If `https` with the root still warns, write the browser and its version.

## 6. Other T-543 clients

For each client, at `hold_primary`, write the time and when sites opened again. Also write how many plaintext queries a minute it sends during failover in the strict mode the panel builds for it (expected: zero; tell us any other number).

| Client | Failover time (s) | Plaintext queries a minute | Notes |
|---|---|---|---|
| Windows 11 with DoH (AllowFallbackToUdp off) | | | |
| Linux with systemd-resolved and DNSOverTLS=yes | | | |
| dnscrypt-proxy (which stamp did it use?) | | | |
| A DoH, DoT or DoQ app that takes only one stamp (app name) | | | |

For dnscrypt-proxy and the single-stamp apps write whether they honour `bootstrap_ipi`.

## 7. At the end

1. Send us the JSON report, this filled file and the times of the `MARK` lines.
2. If needed, open the IP claim link again and repeat the run.
3. Remove every profile and root certificate you installed for the test.
