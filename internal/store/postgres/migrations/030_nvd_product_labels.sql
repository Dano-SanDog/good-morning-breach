UPDATE data_sources
SET content_policy = 'system_summary',
    permitted_use = 'Use the NVD API with the required notice. Collect only CVEs with a CVSS v3 critical rating published in the last 72 hours, once per hour without an API key. Store a headline built from the CVE ID and the start of its description, with a link to the original record. Product labels may be extracted locally and must be identified as created by Good Morning Breach, not attributed to NVD.',
    attribution = 'Original record: NVD. This product uses the NVD API but is not endorsed or certified by the NVD.',
    updated_at = clock_timestamp()
WHERE id = 'nvd-critical-cves'
  AND address = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
  AND license_name = 'NVD API Terms of Use'
  AND license_url = 'https://nvd.nist.gov/developers/terms-of-use'
  AND format = 'nvd_json'
  AND rights_class = 'licensed'
  AND content_policy = 'headline_link'
  AND permitted_use = 'Use of the NVD API with the required notice. This collector requests only CVEs with a CVSS v3 critical rating published in the last 72 hours, once per hour without an API key, and stores only a headline built from the CVE ID and the start of its description, with a link to the NVD record.'
  AND attribution = 'Source: NVD. Headline shortened from the CVE description. This product uses the NVD API but is not endorsed or certified by the NVD.';
