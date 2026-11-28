"""Unit tests for parsing, features and the DGA generators.  Run: python -m pytest -q"""
import datetime as dt
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dgaguard.attack import MarkovDGA, classic_dga  # noqa: E402
from dgaguard.domain import extract_domains, normalise  # noqa: E402
from dgaguard.features import (FEATURE_NAMES, NgramModel, extract,  # noqa: E402
                               featurise_out_of_fold)
from dgaguard.sources import read_log  # noqa: E402


def test_normalise_strips_subdomain_suffix_and_url_parts():
    assert normalise("https://mail.Example.co.uk:443/login?x=1") == ("example", "co.uk")
    assert normalise("cvyh1po636avyrsxebwbkn7.ddns.net")[0] == "cvyh1po636avyrsxebwbkn7"
    assert normalise("google.com.")[0] == "google"
    assert normalise("")[0] == ""


def test_extract_domains_from_bind_log_line():
    line = ("23-Nov-2026 09:00:00.839 queries: info: client 192.168.1.10#61889 "
            "(outlook.office365.com): query: outlook.office365.com IN A +E(0) (192.168.1.1)")
    assert set(extract_domains(line)) == {"outlook.office365.com"}


def test_read_log_attributes_query_to_client(tmp_path):
    p = tmp_path / "q.log"
    p.write_text("client 10.0.0.5#1234 (abc.example.com): query: abc.example.com IN A\n")
    assert [(e.host, e.domain) for e in read_log(p)] == [("10.0.0.5", "abc.example.com")]


def test_ngram_model_prefers_wordlike_names():
    lm = NgramModel(3).fit(["google", "facebook", "wikipedia", "amazon", "bookstore", "goodreads"])
    assert lm.score("goodbook")[0] > lm.score("xjkq8vze")[0]


def test_features_shape_and_values():
    bi = NgramModel(2).fit(["google"])
    tri = NgramModel(3).fit(["google"])
    dga = NgramModel(3).fit(["xjkq8vze"])
    f = dict(zip(FEATURE_NAMES, extract("ab12-c", bi, tri, dga)))
    assert len(f) == len(FEATURE_NAMES)
    assert f["length"] == 6 and f["hyphen_count"] == 1 and f["max_digit_run"] == 2
    assert f["letter_digit_switches"] == 1 / 6


def test_out_of_fold_features_do_not_see_their_own_ngrams():
    # Each name is unique, so out-of-fold its trigrams are mostly unseen,
    # whereas an in-sample model would have seen all of them (the leak).
    names = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"] * 1
    X = featurise_out_of_fold(names, [0] * len(names), k=4)
    unseen = X[:, FEATURE_NAMES.index("unseen_trigram_ratio")]
    assert (unseen > 0).all()


def test_dgas_are_deterministic_per_date():
    d = dt.date(2026, 11, 23)
    assert classic_dga(d) == classic_dga(d)
    assert classic_dga(d) != classic_dga(d + dt.timedelta(days=1))
    gen = MarkovDGA(order=2).fit(["google", "facebook", "wikipedia", "amazon", "booking"] * 5)
    assert gen.domains_for_date(d, 5) == gen.domains_for_date(d, 5)
