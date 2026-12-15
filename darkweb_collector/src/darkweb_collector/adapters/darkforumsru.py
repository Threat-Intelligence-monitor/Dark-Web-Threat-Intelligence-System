from __future__ import annotations

from darkweb_collector.adapters.darkforums import DarkforumsAdapter
from darkweb_collector.sites.darkforums import parse_darkforums_detail, parse_darkforums_list


def parse_darkforumsru_list(url: str, html: str, max_topics: int = 5) -> dict:
    return parse_darkforums_list(url, html, max_topics, site_name="darkforumsru")


def parse_darkforumsru_detail(url: str, html: str) -> dict:
    return parse_darkforums_detail(url, html, site_name="darkforumsru")


class DarkforumsRuAdapter(DarkforumsAdapter):
    """DarkForums' new home, darkforums.ru: same MyBB layout, separate site key.

    The old darkforums.as entry stays registered (and visible) even though the
    domain is gone, so the two sources never share frontier rows or artifacts.
    """

    site_name = "darkforumsru"
    feed_default_host = "darkforums.ru"
    list_parser = staticmethod(parse_darkforumsru_list)
    detail_parser = staticmethod(parse_darkforumsru_detail)
