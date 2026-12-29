"""AI training/RAG scrapers as a distinct policy class: self-identifying AI bots are classified separately from
verified search engines and generic bots, so an operator can allow / rate-limit / tarpit / block them on their
own terms."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("SERVER_SECRET", "test-fortress-server-secret-0123456789abcdef")
os.environ.setdefault("ALLOWED_HOSTS", "*")
sys.path.insert(0, ROOT)

from fortress import crawlers   # noqa: E402


def test_known_ai_scrapers_are_classified():
    for ua in ("Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)",
               "Mozilla/5.0 (compatible; ClaudeBot/1.0; +https://anthropic.com)",
               "CCBot/2.0 (https://commoncrawl.org/faq/)",
               "Mozilla/5.0 (compatible; PerplexityBot/1.0)",
               "meta-externalagent/1.1",
               "Bytespider"):
        assert crawlers.ai_scraper_claim(ua), ua


def test_real_browser_is_not_an_ai_scraper():
    assert crawlers.ai_scraper_claim(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120 Safari/537.36") == ""


def test_verified_search_is_not_lumped_in():
    # Googlebot/Bingbot belong to the verified-search class, NOT the AI-scraper class
    assert crawlers.ai_scraper_claim("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)") == ""
    assert crawlers.ai_scraper_claim("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)") == ""


def test_extra_tokens_extend_the_list():
    assert crawlers.ai_scraper_claim("my-internal-rag-crawler/1.0", extra=("my-internal-rag-crawler",))
    assert crawlers.ai_scraper_claim("my-internal-rag-crawler/1.0") == ""      # not built-in


def test_name_returned_is_the_matched_token():
    assert crawlers.ai_scraper_claim("something GPTBot/1.1 here") == "gptbot"
