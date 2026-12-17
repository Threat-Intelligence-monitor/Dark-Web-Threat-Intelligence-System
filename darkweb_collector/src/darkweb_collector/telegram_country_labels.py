"""Country/territory mentions, never inferred sender or victim location."""
from functools import lru_cache
import re

from babel import Locale
import pycountry


_FLAGS = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
_ABBREVIATIONS = re.compile(r"(?<![A-Za-z0-9_])(?:USA|U\.S\.A\.|UK|U\.K\.)(?![A-Za-z0-9_])")
_AMBIGUOUS = {"georgia", "jordan", "chad", "jersey", "congo", "guinea", "turkey"}
_LABELED = re.compile(r"(?:国家(?:/地区)?|地区|country)\s*[:：]\s*(Georgia|Jordan|Chad|Jersey|Congo|Guinea|Turkey|[A-Za-z]{2,3})(?![A-Za-z])", re.IGNORECASE)


@lru_cache(maxsize=1)
def _country_data():
    chinese, english = Locale.parse('zh_CN').territories, Locale.parse('en').territories
    names, aliases = {}, {}
    for country in pycountry.countries:
        code = country.alpha_2
        names[code] = chinese.get(code, country.name)
        for value in {country.name, getattr(country, 'official_name', ''), getattr(country, 'common_name', ''), chinese.get(code, ''), english.get(code, '')}:
            if value and value.casefold() not in _AMBIGUOUS:
                aliases[value.casefold()] = code
    names.update(HK='中国香港', MO='中国澳门', TW='中国台湾')
    aliases.update({'中国香港': 'HK', '中国澳门': 'MO', '中国台湾': 'TW', '美国': 'US', '英国': 'GB', '俄罗斯': 'RU'})
    expressions = []
    for value in sorted(aliases, key=len, reverse=True):
        left = r"(?<![A-Za-z0-9_])" if value[0].isascii() and value[0].isalnum() else ''
        right = r"(?![A-Za-z0-9_])" if value[-1].isascii() and value[-1].isalnum() else ''
        expressions.append(left + re.escape(value) + right)
    return names, aliases, re.compile('|'.join(expressions), re.IGNORECASE)


def countries_for_message(text: str, ocr_text: str = '') -> list[dict]:
    names, aliases, expression = _country_data()
    found = {}
    for field, value in (('telegram_text', str(text or '')[:20000]), ('telegram_ocr_text', str(ocr_text or '')[:80000])):
        matches = [(match.start(), aliases.get(match.group(0).casefold()), match.group(0)) for match in expression.finditer(value)]
        for match in _FLAGS.finditer(value):
            code = ''.join(chr(ord(char) - 0x1F1E6 + 65) for char in match.group(0))
            matches.append((match.start(), code, match.group(0)))
        for match in _ABBREVIATIONS.finditer(value):
            code = 'US' if match.group(0).replace('.', '') == 'USA' else 'GB'
            matches.append((match.start(), code, match.group(0)))
        for match in _LABELED.finditer(value):
            term = match.group(1)
            code = 'GB' if term.upper() == 'UK' else term.upper()
            if code not in names:
                try:
                    code = pycountry.countries.lookup(term).alpha_2
                except LookupError:
                    continue
            matches.append((match.start(), code, term))
        for _, code, term in sorted(matches):
            if code not in names:
                continue
            if code not in found:
                found[code] = {'code': code, 'name': names[code], 'mentions': []}
            mention = {'field': field, 'value': term}
            if mention not in found[code]['mentions'] and len(found[code]['mentions']) < 4:
                found[code]['mentions'].append(mention)
    return list(found.values())
