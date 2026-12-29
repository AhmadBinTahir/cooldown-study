# Protocol: how many days should a new release wait?

Written and committed before the confirmation data were collected or analysed.

## Question
Package managers and update bots can refuse releases younger than a set number of days (a cooldown, or minimum release age). A longer wait gives others time to notice a hijacked release, but also holds back security fixes. How do the benefit and the cost change with each extra day?

## Benefit
- **Unit:** the first malicious release of an npm package that already had a clean history of at least 90 days.
- **Source:** OSV malicious-package records (`MAL-`) that name specific versions, not withdrawn. Publish times come from the npm registry, which keeps the times of removed versions.
- **Caught within N days:** the first public OSV record appeared at most N days after the malicious release. A record stamped exactly 00:00:00 counts as known at the end of that day. Records older than the release are excluded and counted.
- **Two ways to count:** every package equally, and every attack day (UTC date of the malicious release) equally.
- Intervals: 2,000 bootstrap samples of whole attack days.

## Cost
- **Unit:** a fix event, meaning one package on one advisory alert day, with the lowest release outside every range announced that day (definition and code reused from the author's patch-shelf-life study).
- **Held back at N days:** the fix was younger than N days when the advisory was alerted. Extra exposure is max(0, N - age) days.
- Main period: alerts from 2025-01-01. Intervals: 2,000 bootstrap samples of whole packages.
- This is the cost **without** an exemption for security updates. Tools that exempt them avoid it only once an advisory exists.

## Already seen (exploration)
- Benefit: a random 500 of the 15,488 candidate npm packages; 80 qualified, on 33 attack days. Results: `results/explore_benefit_npm.json`.
- Cost: all npm fix events. Results: `results/explore_cost_npm.json`.

## Hypotheses for the unseen data
Benefit, on the other 14,988 npm candidates:
- **H1.** A 3-day wait catches at least 75% of taken-over packages.
- **H2.** Going from 3 to 14 days catches less than 5 percentage points more, per package.
- **H3.** Counting packages overstates protection: at 3 days the per-package share is higher than the per-attack-day share by at least 5 points.

Cost, on PyPI, where the age of fixes at alert has not been examined:
- **H4.** Going from 3 to 14 days holds back at least 10 percentage points more fixes.
- **H5.** At 7 days, at least 25% of fixes are held back.

A hypothesis is **supported** if the estimate meets the threshold and the 95% interval lies wholly on that side of it, **leaning** if only the estimate meets it, and **not supported** otherwise. All five are reported whatever the result.

## Sensitivity checks fixed now
Only attack days not seen during exploration (the strict holdout, because one attack can hit packages in both halves); attack days at most two days apart joined; at least 10 clean versions; at least 365 days of clean history; by year. For cost: all years, and high or critical advisories only.

## Known limits
An attack that nobody has reported is not in the data, so every catch rate is an upper bound on real protection. The OSV record can be later than the first public warning, which works in the other direction. Counts are packages, not installs. Waiting works only if somebody else looks at the release during the wait.

## Input files (SHA-256)
OSV exports downloaded 2026-12-29.
```
5ed1f05ff92258b0a37d94e3c036cb9fa260f7ada5d7ab6f927e52fca7c3145f  npm.zip
de5a2558069bffc297176433d811973a20b9b5b0a3922a76b6e5f8644439d85e  PyPI.zip
f396505a54b461a997ea03b5e36a236b1fbca52d172eeb44f73a836d0d65e444  npm_mal_specific.json
be9f83a4b33a73b020a35c493eee81b3e8d0cb579f1691cc1058df4525a68340  npm_releases.json
eae232117aac4555e430ec93fa11e20cfa9e49b86a9440f3617882f634e6d7aa  pypi_releases.json
```

## Change log
- **2026-12-29, after an independent review of the results.** Earlier results are kept in `results/*_before_review.json`. No outcome changed.
  - npm's own `-security` placeholder versions no longer count as malicious releases (test set 2,266 to 2,262 packages).
  - The check on unseen attack days was misjudged when it was planned. It removes large attacks by design, whatever the data, so it describes small attacks and not new ones. `extra.py` shows this by drawing the exploration packages again 1,000 times.
  - Not stated above, now stated: fix events leave out yanked releases and fixes already covered by another known advisory. `with_covered_fixes` gives the cost with them.
  - The PyPI release dates had been downloaded for an earlier study before this protocol was written. The age of PyPI fixes had not been examined.
  - Exploratory additions, chosen after seeing the results: attack size, weekly downloads, what the registry did with the release, follow-up of at least 90 days, last listed release as the start, and exact times for the cost.
