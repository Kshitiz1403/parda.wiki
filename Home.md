<p align="center"><img src="images/hero.png" alt="Parda (पर्दा, curtain): a stage curtain covering all but the last four digits of an Aadhaar number"></p>

Parda finds Aadhaar numbers, PANs, card numbers and secrets in OpenTelemetry logs and traces and removes them before they leave your network. What sets it apart: it reads what a value is called, not only whether its checksum passes, so it masks the Aadhaar number and leaves alone the UPI reference that looks just like it.

## Logs copy personal data to places nobody guards

Services log request bodies, headers and error messages. In an Indian fintech those lines carry Aadhaar numbers, PANs, card numbers, OTPs and bearer tokens. Logs live for months, many people can read them, and they are often shipped to an outside vendor. One careless debug line puts customers' data in several more places that can leak.

Existing tools pick one of two compromises. A list of patterns, like the OpenTelemetry Collector's redaction processor, masks every 12-digit order ID along with the Aadhaar numbers. A checksum, like Presidio and alcatraz use, is better, but it still passes 1 in 10 random numbers. UPI references (RRNs) are 12 digits too, so a checksum-only tool masks about a tenth of the IDs engineers use to trace a payment.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wiki/Kshitiz1403/parda/images/problem-dark.png">
  <img src="images/problem-light.png" alt="The same three log fields through a checksum-only tool and through Parda. Both mask the labelled Aadhaar number. The checksum-only tool also masks the UPI reference that passes the checksum by chance; Parda leaves it, because its label names it as a UPI reference.">
</picture>

Both RRNs above have the shape of an Aadhaar number. The first passes the Aadhaar checksum by chance, as one in ten do, so a checksum-only tool masks it. Parda reads the label and leaves it.

## A checksum catches typos, not look-alikes

Many ID numbers end in a check digit: a last digit worked out from all the others by a fixed formula, so that a mistyped number can be caught before anyone looks it up. A detector runs the formula in reverse. If a run of digits of the right length has the right last digit, it is probably a real ID and not just any number.

### Luhn, for card numbers

From the right, double every second digit (taking 9 off any result over 9), then add everything up. The number is valid if the total is a multiple of 10.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wiki/Kshitiz1403/parda/images/checksum-dark.png">
  <img src="images/checksum-light.png" alt="The Luhn check on the test card 4111 1111 1111 1111. Every second digit from the right is doubled: the 4 becomes 8 and seven 1s become 2s, adding up to 22. The eight digits kept add up to 8. The total is 30, a multiple of 10, so the number is valid. With a last digit of 2 the total is 31, which is invalid.">
</picture>

Highlighted digits are doubled. Luhn catches every single wrong digit and most swaps of two neighbours, but not 09 for 90.

### Verhoeff, for Aadhaar numbers

UIDAI chose a stronger formula for the 12th digit. Instead of adding, Verhoeff combines digits through a small multiplication table built from the symmetries of a pentagon, and shuffles each digit according to its position first. It catches every single wrong digit and every swap of neighbouring digits. In code it is three small lookup tables and one loop.

### PAN has no public formula

Its last letter is a check character, but the formula isn't published. Parda checks the structure instead: 5 letters, 4 digits, 1 letter, with a valid holder type as the fourth letter.

### Why one in ten passes

For any first 11 digits, exactly one of the ten possible last digits makes the number valid, so a random number passes with a chance of 1 in 10. For catching typos that is excellent. For finding Aadhaar numbers it means one in ten 12-digit order IDs, ledger entries and UPI references is flagged. A UPI reference starts with the last digit of the year, so in 2026 it starts with 6, which an Aadhaar number may do too, and it isn't a palindrome. The extra Aadhaar rules don't rule it out.

So Parda treats the checksum as one piece of evidence and weighs it against the label, as the [confidence table](#confidence) shows. A UPI reference that passes by chance is still left alone because its label says `rrn`, and a mistyped Aadhaar number that fails the check is still masked because its label says `aadhaar`.

## It runs in the Collector, for every service at once

Parda is a Go library with two front ends. The **Collector processor** sits between the receiver and the exporter of an OpenTelemetry Collector, so it covers every service, in any language, with no code change. The **slog handler** wraps a Go service's logger so values never leave the process. You can use both: the second pass leaves the first one's output alone.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wiki/Kshitiz1403/parda/images/where-dark.png">
  <img src="images/where-light.png" alt="Go services with the slog handler and any other service send OTLP to the OpenTelemetry Collector. Inside it, the parda processor sits between the receiver and the exporter, which sends clean data to the log store. Parda also counts its findings in a metric, which a dashboard reads.">
</picture>

Parda changes the data in place on its way through the Collector. The only thing it adds is a count of what it removed, which never holds a value.

In the Collector:

```yaml
processors:
  parda:
    keys:
      password: redact
      otp: redact
```

In a Go service:

```go
r, _ := redact.New(redact.DefaultPolicy())
h := pardaslog.NewHandler(next, r)
log := slog.New(h)
```

| Package | Job |
| :-- | :-- |
| `detect` | The engine: finds values in text and returns positions and a confidence, never the values themselves |
| `redact` | Applies a policy to what detect finds, in text, attributes, structs and maps |
| `pardaslog` | Wraps any `slog.Handler` |
| `pardaprocessor` | The Collector processor, its own Go module so the library keeps no dependencies |
| `synth` | Fake Aadhaar numbers, PANs, cards and tokens with valid checksums, for tests |

## Detection is one pass with five steps

There are no regular expressions. A hand-written scanner reads the text once, left to right, so the cost grows with the length of the text and never faster: a hostile log line can't stall the Collector. Clean text allocates no memory at all.

| Step | What happens |
| :-- | :-- |
| Find a candidate | A digit, one of a few letters (the start of `eyJ`, `AKIA`, `Bearer`, `Authorization`…), or a `[` that starts one of Parda's own markers, which it skips. |
| Check its shape | Digit groups and separators, lengths, prefixes. Aadhaar can be one run of 12 or 4-4-4 with one consistent separator: a space, hyphen, colon, `+`, `%20` or a no-break space. |
| Check the checksum | Verhoeff for Aadhaar, Luhn and the network's prefix and length for cards, the holder-type letter for PANs, a decodable header for JWTs. |
| Read the label | The attribute key, JSON field or word right before the value. This is what tells an Aadhaar number from a UPI reference. |
| Give a confidence | High, medium or low, from the check and the label together. By default Parda acts on medium and above. |

### What it finds

| Kind | How it checks | By default |
| :-- | :-- | :-- |
| Aadhaar | 12 digits, first digit 2 to 9, not a palindrome, Verhoeff check digit | mask, keep the last 4 |
| PAN | 5 letters, 4 digits, 1 letter; the 4th letter is a holder type (P for a person, C for a company…). Lower case only when a label names it | mask, keep the last 4 |
| Card | Network prefix and length (Visa, Mastercard incl. 2-series, Amex, Diners, JCB, UnionPay, Discover, Maestro, RuPay 60, 65, 81, 82, 508), then Luhn | mask, keep the last 4 |
| JWT | Starts `eyJ`; the header decodes to JSON with an `alg`. Tokens cut short by a log line limit still count | redact |
| Auth header | `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token` in raw dumps, JSON, escaped JSON, a printed Go `http.Header`, logfmt and curl; bare `Bearer` tokens; `Basic` credentials that decode to `user:password` | redact |
| API key | Prefixes and lengths from gitleaks: AWS `AKIA`/`ASIA`, Google `AIza`, GitHub `ghp_`…, GitLab, Slack, Stripe | redact |

### One line, two numbers, two answers

| Field | What Parda decides |
| :-- | :-- |
| `"order_id":"634512345673"` | Passes the Aadhaar checksum. Reading back from the number, the label is `order_id`, which names another kind of number. **Low: left alone.** |
| `"aadhaar":"3123 4567 8909"` | Passes the checksum, and the label names it. **High: masked** to `"XXXX XXXX 8909"`. |

## A label has to touch the value

From the start of a number, Parda reads backwards over quotes, colons, equals signs and spaces to the nearest word. Filler words such as `no`, `number` and `id` are skipped, and run-together or camelCase names are split, so `aadhaarNumber`, `TXN_ID` and `orderid` are understood. Hindi labels count too: आधार, पैन, कार्ड. If nothing in the text names the value, the attribute key does.

The first meaningful word decides. If it isn't a label word, reading stops there. That rule is what keeps Parda safe by default: a stray word earlier in a sentence can never hide a number.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wiki/Kshitiz1403/parda/images/labels-dark.png">
  <img src="images/labels-light.png" alt="Two sentences read backwards from the number. In 'order placed by 3123 4567 8909' the reading stops at 'by', so 'order' never counts and the number is masked. In 'UPI txn no. 634512345673' the filler 'no.' is skipped and the reading lands on 'txn', which names a payment, so the number is left alone.">
</picture>

Words read in each line are boxed; grey words are never read.

### Confidence

| Check passes? | The label… | Confidence | By default |
| :-- | :-- | :-- | :-- |
| yes | names it, or a word within reach does | high | masked |
| yes | is missing or neutral | medium | masked |
| no | names it, as with `aadhaar=312345678901`, a typo | medium | masked |
| yes | names something else: `rrn`, `utr`, `order_id`, `timestamp`… | low | left alone |

A label that names both, like `aadhaar_txn_id`, gives medium. Teams who would rather over-redact set `min_confidence: low`.

## Overlapping numbers are masked as one

A run of four-digit groups can hold more than one window that passes a check. Masking each window on its own can leave a real number readable: the last four digits a mask keeps become the first group of the next number. The fuzz tests were written to catch exactly this.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wiki/Kshitiz1403/parda/images/overlaps-dark.png">
  <img src="images/overlaps-light.png" alt="Five digit groups: 1234 5678 3123 4567 8909. The window 1234 5678 3123 passes the check by chance; the window 3123 4567 8909 is the real Aadhaar number. Masking only the first window leaves 3123 4567 8909 readable. Parda merges the two windows and masks all but the last four digits.">
</picture>

When a new match overlaps the last one, Parda extends the last one instead, so the mask always covers the whole run.

Other traps it steps around:

- UUIDs whose groups happen to be all digits, hex trace IDs, decimals, and timestamps in milliseconds or nanoseconds.
- A `\n` escaped inside a JSON string right before a number, and percent-escapes in URLs such as `%3D` and `%20`.
- Card numbers typed in the "wrong" groups: Amex in fours, not 4-6-5. The fuzzer found that one.

## Redaction fails closed and never repeats itself

| Action | Writes |
| :-- | :-- |
| `redact` | `[REDACTED:pan]` |
| `mask` | `XXXXXX234Z`: all but the last 4; everything if the value is under 10 characters |
| `hash` | `[HMAC:pan:…]`: HMAC-SHA256 with a secret key of 32 bytes or more. For Aadhaar, PAN and card numbers, spacing and case don't change it, so one customer can be followed across services |
| `drop` | nothing: the whole log record or span is discarded |
| `keep` | the value, unchanged but reported, to try a policy before turning it on |

- **Fails closed.** A kind the policy forgets is redacted. A misspelt kind or action is an error, so the Collector refuses to start. If anything panics during redaction, the whole value becomes `[REDACTED:error]`.
- **Safe to run twice.** The scanner skips Parda's own markers, so telemetry redacted in the service passes through the Collector unchanged. Markers have a strict format, so ordinary text can't pose as one.
- **Never holds what it found.** A match is positions, a finding is kind, action and attribute key. The key itself is redacted, in case a map was keyed by Aadhaar number.
- **Names, not only shapes.** OTPs and passwords have no shape, so a policy names them. The rule applies to the attribute and to the same field inside text: `{"otp":"482113"}` in a logged body, `otp=482113` in logfmt.

Structured values are checked both as JSON and as Go prints them with `%+v`, because log handlers use one or the other and only `%+v` shows unexported fields.

## The processor reads every field that can carry text

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wiki/Kshitiz1403/parda/images/collector-dark.png">
  <img src="images/collector-light.png" alt="The structure of OpenTelemetry data. Parda reads resource attributes, scope attributes, log record attributes, bodies and event names, and span names, attributes, status messages, events and links. It leaves scope names, severity text and trace state alone.">
</picture>

Highlighted fields are read and redacted; grey ones are left alone. Maps and lists are walked at any depth, and attribute keys are checked too.

`drop` removes the log record or span, and any scope or resource left empty. Every finding is counted in `otelcol_processor_parda_findings`, by kind, action, attribute and service:

```
otelcol_processor_parda_findings{action="mask",key="http.request.body",kind="aadhaar",service="kyc-api"} 1
```

It costs about 1.7 µs per log record with eight attributes, roughly 590,000 records a second on one core of a Ryzen 5 4600H. Rules for named fields add about 0.9 µs.

## Tested by trying to break it

| Test | What it proves |
| :-- | :-- |
| Unit tests | Presidio's published Aadhaar and PAN values, plus the formats real Go and JSON logs produce: escaped JSON, URLs, printed headers, Hindi labels. |
| Fuzzing | Plants a real-looking value in random text and checks it is always covered. It found that Amex numbers typed in fours were missed. CI fuzzes every pull request. |
| Linear time | Each trigger repeated to 256 KB must scan in under a second. It caught `cookie:` repeated, which took 61 seconds on 1 MB before the fix. |
| Mutation testing | The processor was broken in nine ways, one at a time. The tests caught all nine. |
| End to end | CI builds a real Collector, sends it leaky OTLP data and checks the output file, the Collector's own log and its metrics. |
| The demo | Its test finds leaks in the unredacted logs with patterns of its own, so it doesn't trust Parda. In one run, none of 733 leaked values got through, all 154 UPI references stayed readable and all 20 trace URLs were masked. |

## Against Presidio and alcatraz, labels make the difference

Four tools read the same 32,000 made-up telemetry attributes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wiki/Kshitiz1403/parda/images/compare-dark.png">
  <img src="images/compare-light.png" alt="Named Aadhaar numbers found: Parda 100%, alcatraz, Presidio and patterns 83%. Labelled UPI references wrongly flagged: Parda 0%, alcatraz and Presidio 10%, patterns 100%. Aadhaar numbers in a field called reference found: Parda 0%, the others 100%. Time per attribute: Parda 0.5 µs, alcatraz 1.7 µs, Presidio 64 µs, patterns 4.9 µs.">
</picture>

We wrote the test data, so this shows how the tools differ, not how they would score on your logs. Without a label Parda is no better than a checksum, and a misleading label such as `reference` hides an Aadhaar number from it. Times are for one core of a Ryzen 5 4600H.

## The demo leaks on purpose and shows where to fix it

[parda-demo](https://github.com/Kshitiz1403/parda-demo) is a made-up payments company. Its services leak the way real code does: a forgotten debug log of request bodies, a card number in an error, request headers dumped when the bank times out, an Aadhaar number in a URL that tracing records. `docker compose up --build` starts everything with a Grafana dashboard.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/wiki/Kshitiz1403/parda/images/demo-dark.png">
  <img src="images/demo-light.png" alt="Customers send requests to payments-api and kyc-api, which call bank-gateway. All three send logs and traces to one Collector. There, logs go through Parda to Grafana, and a copy also goes straight to Grafana without Parda, for the comparison panel. Grafana shows leaks by service and where to fix them.">
</picture>

Every log goes down two paths, so the dashboard can show the same lines with and without Parda. A real Collector would only have the first.

The dashboard's "where to fix it" table names the service, attribute and kind of every leak. Turning off kyc-api's body logging (`LOG_REQUEST_BODIES=false`) drops its line from about 350 leaks a minute to about 100. What's left is the Aadhaar number in the URL it calls, which tracing records as `url.full`: the next fix, at the top of the table.

## The decisions behind it

- **Build the engine, borrow the rules.** Aadhaar and PAN rules come from Presidio and key prefixes from gitleaks, both MIT and credited. Presidio itself isn't used: it's Python, more than 100 times slower per attribute in the comparison, and a Collector would have to call it over the network.
- **A scanner, not regular expressions.** It guarantees linear time and zero allocations on clean text, and does what patterns can't: checksums, reading labels, merging overlaps.
- **Confidence, not yes or no.** Teams pick their own trade-off with one setting instead of forking the rules.
- **Count, don't only redact.** Redaction stops the damage; the counts by service and attribute tell you which code to fix.

### Not done yet

- The `parda scan` CLI, for logs already stored.
- Detectors for UPI IDs, phone numbers, email addresses and names.
- Base64 and other encoded data, and metric attributes, aren't read.
