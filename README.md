# cooldown-study

How many days should a new release wait before you install it? What a waiting period (cooldown, minimum release age) catches and what it delays.

Protocol, code, tests and aggregate results for the study *Loud Attacks, Quiet Attacks: What a Waiting Period for New Releases Buys and Costs*, by Ahmad Bin Tahir.

- [PROTOCOL.md](PROTOCOL.md): definitions and hypotheses, committed before the test data were collected, with a log of every later change.
- `collect/`: lists candidate records and fetches publish times and downloads from the npm registry. No package is downloaded or run.
- `analysis/cooldown.py`: the analysis in the protocol. `extra.py` and `cost_hours.py`: checks chosen after the results were known.
- `results/`: the numbers in the paper. `*_before_review.json` holds the results before the corrections listed in the protocol.
- [paper/cooldown-study.pdf](paper/cooldown-study.pdf): the preprint.

## Run it

You need Python 3.11 or later. `npm_releases.json` and `pypi_releases.json` come from the collectors in [patch-shelf-life](https://github.com/AhmadBinTahir/patch-shelf-life).

```sh
pip install -r requirements.txt
python -m pytest -q tests
curl -o npm.zip https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
python collect/candidates.py npm.zip candidates.json
python collect/npm_times.py candidates.json explore.json explore
python collect/npm_times.py candidates.json confirm.json confirm
python analysis/cooldown.py benefit candidates.json confirm.json explore.json results/benefit_npm.json
python analysis/cooldown.py cost npm npm.zip npm_releases.json results/explore_cost_npm.json
```

The public records change every day, so a new download will give slightly different numbers.
