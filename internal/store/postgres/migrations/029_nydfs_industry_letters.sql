ALTER TABLE data_sources DROP CONSTRAINT IF EXISTS data_sources_format_check;
ALTER TABLE data_sources
    ADD CONSTRAINT data_sources_format_check
    CHECK (format IN ('rss', 'cisa_kev_json', 'github_advisories_json', 'nvd_json', 'hibp_breaches_json', 'hacker_news_json', 'nydfs_industry_letters_html'));

INSERT INTO data_sources (
    id,
    name,
    address,
    license_name,
    license_url,
    permitted_use,
    attribution,
    content_policy,
    poll_interval_seconds,
    enabled,
    format,
    require_complete_title
) VALUES (
    'nydfs-industry-letters',
    'New York State Department of Financial Services Cybersecurity Industry Letters',
    'https://www.dfs.ny.gov/industry_guidance/industry_letters',
    'DFS General Disclaimer (non-commercial, unaltered reproduction)',
    'https://www.dfs.ny.gov/disclaimer',
    'Non-commercial use only. Reproduce content unchanged and note that it was made available by DFS. Collect only complete titles and links for industry letters categorized as Cybersecurity. Do not store article text or summaries, use DFS seals, or imply endorsement.',
    'Source: New York State Department of Financial Services (DFS). Made available by DFS. Terms: https://www.dfs.ny.gov/disclaimer',
    'headline_link',
    3600,
    true,
    'nydfs_industry_letters_html',
    true
)
ON CONFLICT (id) DO NOTHING;
