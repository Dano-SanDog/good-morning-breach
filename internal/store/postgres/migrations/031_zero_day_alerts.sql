ALTER TABLE stories
    ADD COLUMN zero_day boolean NOT NULL DEFAULT false,
    ADD COLUMN zero_day_hint boolean NOT NULL DEFAULT false;
CREATE INDEX stories_zero_day_created_at_idx ON stories (created_at) WHERE zero_day;
GRANT UPDATE (zero_day, zero_day_hint) ON stories TO gb_app;

ALTER TABLE data_sources DROP CONSTRAINT IF EXISTS data_sources_format_check;
ALTER TABLE data_sources
    ADD CONSTRAINT data_sources_format_check
    CHECK (format IN ('rss', 'rss_exploit_cues', 'cisa_kev_json', 'github_advisories_json', 'nvd_json', 'hibp_breaches_json', 'hacker_news_json', 'nydfs_industry_letters_html'));

INSERT INTO data_sources (
    id,
    name,
    address,
    license_name,
    license_url,
    permitted_use,
    attribution,
    content_policy,
    rights_class,
    poll_interval_seconds,
    enabled,
    format
) VALUES (
    'chrome-releases',
    'Chrome Releases',
    'https://feeds.feedburner.com/GoogleChromeReleases',
    'Google Terms of Service (no open content license found)',
    'https://policies.google.com/terms',
    'Headline, source name, and link only. The release post text is read locally and transiently to detect the Google statement that an exploit exists in the wild, and is never stored or shown.',
    'Source: Chrome Releases (Google). Terms: https://policies.google.com/terms',
    'headline_link',
    'all_rights_reserved',
    3600,
    true,
    'rss_exploit_cues'
)
ON CONFLICT (id) DO NOTHING;
