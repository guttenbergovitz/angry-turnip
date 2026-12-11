package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/guttenbergovitz/angry-turnip/internal/types"
)

// getFloat64FromMap safely extracts float64 value from map, returns 0 if key missing or wrong type.
func getFloat64FromMap(m map[string]any, key string) float64 {
	val, ok := m[key]
	if !ok {
		return 0
	}
	f, ok := val.(float64)
	if !ok {
		return 0
	}
	return f
}

// getStringFromMap safely extracts string value from map, returns "" if key missing or wrong type.
func getStringFromMap(m map[string]any, key string) string {
	val, ok := m[key]
	if !ok {
		return ""
	}
	s, ok := val.(string)
	if !ok {
		return ""
	}
	return s
}

// Client provides access to OSV API.
type Client struct {
	endpoint   string
	timeout    int
	httpClient *http.Client
}

// New creates a new OSV client with given endpoint and timeout.
func New(endpoint string, timeout int) *Client {
	return &Client{
		endpoint: endpoint,
		timeout:  timeout,
		httpClient: &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
		},
	}
}

// SetHTTPTransport overrides the underlying HTTP RoundTripper for offline snapshot testing.
func (c *Client) SetHTTPTransport(rt http.RoundTripper) {
	if c.httpClient == nil {
		c.httpClient = &http.Client{Timeout: time.Duration(c.timeout) * time.Second}
	}
	c.httpClient.Transport = rt
}

// QueryRequest represents a request to OSV API.
type QueryRequest struct {
	Package struct {
		PURL string `json:"purl"`
	} `json:"package"`
}

// QueryResponse represents the OSV API response.
type QueryResponse struct {
	Vulns []struct {
		ID         string      `json:"id"`
		Aliases    []string    `json:"aliases"`
		Summary    string      `json:"summary"`
		Details    string      `json:"details"`
		Severity   interface{} `json:"severity"` // Can be string, array, or object
		Published  string      `json:"published"`
		Modified   string      `json:"modified"`
		References []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"references"`
		Affected []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Events []struct {
					Fixed string `json:"fixed"`
				} `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
		DatabaseSpecific interface{} `json:"database_specific"` // Contains CVSS info
		// For NVD/CVE data
		CVSSv3 *struct {
			Score        float64 `json:"score"`
			Vector       string  `json:"vectorString"`
			BaseScore    float64 `json:"baseScore"`
			BaseSeverity string  `json:"baseSeverity"`
		} `json:"cvssv3"`
		CVSSv2 *struct {
			Score float64 `json:"score"`
		} `json:"cvssv2"`
	} `json:"vulns"`
}

// QueryBatchRequest represents a batch query request to POST /v1/querybatch.
type QueryBatchRequest struct {
	Queries []QueryRequest `json:"queries"`
}

// QueryBatchResult represents a single result entry from POST /v1/querybatch.
type QueryBatchResult struct {
	Vulns []struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
	} `json:"vulns"`
}

// QueryBatchResponse represents the response from POST /v1/querybatch.
type QueryBatchResponse struct {
	Results []QueryBatchResult `json:"results"`
}

// PackageQuery identifies a single package version in an ecosystem for batch querying.
type PackageQuery struct {
	Name      string
	Version   string
	Ecosystem types.Ecosystem
}

const maxOSVBatchSize = 1000

func buildPackagePURL(pkg, version string, ecosystem types.Ecosystem) string {
	purlType := "npm"
	switch ecosystem {
	case types.EcosystemPyPI:
		purlType = "pypi"
	case types.EcosystemGo:
		purlType = "golang"
	case types.EcosystemCargo:
		purlType = "cargo"
	case types.EcosystemPackagist:
		purlType = "composer"
	case types.EcosystemMaven:
		purlType = "maven"
	default:
		purlType = "npm"
	}

	purl := pkg
	if ecosystem == types.EcosystemMaven {
		if groupID, artifactID, ok := strings.Cut(pkg, ":"); ok {
			purl = groupID + "/" + artifactID
		}
	} else if strings.HasPrefix(pkg, "@") {
		purl = strings.ReplaceAll(pkg, "@", "%40")
	}
	return fmt.Sprintf("pkg:%s/%s@%s", purlType, purl, version)
}

func (c *Client) batchEndpoint() string {
	if strings.HasSuffix(c.endpoint, "/v1/query") {
		return strings.TrimSuffix(c.endpoint, "/v1/query") + "/v1/querybatch"
	}
	if strings.HasSuffix(c.endpoint, "/v1/querybatch") {
		return c.endpoint
	}
	return strings.TrimRight(c.endpoint, "/") + "/v1/querybatch"
}

// Query retrieves vulnerabilities for an npm package from OSV API.
func (c *Client) Query(pkg, version string) ([]types.Vulnerability, error) {
	return c.QueryWithEcosystem(pkg, version, types.EcosystemNPM)
}

// QueryWithEcosystem retrieves vulnerabilities for a package in a given ecosystem from OSV API.
func (c *Client) QueryWithEcosystem(pkg, version string, ecosystem types.Ecosystem) ([]types.Vulnerability, error) {
	return c.QueryWithEcosystemContext(context.Background(), pkg, version, ecosystem)
}

func (c *Client) QueryWithEcosystemContext(ctx context.Context, pkg, version string, ecosystem types.Ecosystem) ([]types.Vulnerability, error) {
	req := QueryRequest{}
	req.Package.PURL = buildPackagePURL(pkg, version, ecosystem)

	reqBody, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", c.endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("query OSV: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("OSV API error: %d %s", resp.StatusCode, string(body))
	}

	var queryResp QueryResponse
	if err := json.NewDecoder(resp.Body).Decode(&queryResp); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}

	var vulns []types.Vulnerability
	for _, v := range queryResp.Vulns {
		// Extract severity with fallback to CVSS BaseSeverity
		sev := extractSeverity(v.Severity)
		if sev == "" && v.CVSSv3 != nil && v.CVSSv3.BaseSeverity != "" {
			sev = types.Severity(strings.ToLower(v.CVSSv3.BaseSeverity))
		}
		if sev == "" && v.CVSSv2 != nil && v.CVSSv2.Score > 0 {
			// Derive severity from CVSS v2 score
			sev = deriveSeverityFromCVSSv2(v.CVSSv2.Score)
		}
		if sev == "" {
			sev = types.Unknown
		}

		// Extract CVSS score - try cvssv3 first, then cvssv2, then OSV severity[], then database_specific
		var cvssScore float64
		var cvssVector string
		if v.CVSSv3 != nil {
			if v.CVSSv3.Score > 0 {
				cvssScore = v.CVSSv3.Score
			} else if v.CVSSv3.BaseScore > 0 {
				cvssScore = v.CVSSv3.BaseScore
			}
			cvssVector = v.CVSSv3.Vector
		} else if v.CVSSv2 != nil && v.CVSSv2.Score > 0 {
			cvssScore = v.CVSSv2.Score
		}

		if vec := extractCVSSVectorFromSeverity(v.Severity); vec != "" && cvssVector == "" {
			cvssVector = vec
		}

		// Extract from database_specific (severity and optional numeric cvss_score / cvss_vector)
		if v.DatabaseSpecific != nil {
			if dbSpec, ok := v.DatabaseSpecific.(map[string]any); ok {
				if cvssScore == 0 {
					if score := getFloat64FromMap(dbSpec, "cvss_score"); score > 0 {
						cvssScore = score
					} else if score := getFloat64FromMap(dbSpec, "cvss3_score"); score > 0 {
						cvssScore = score
					}
				}
				if cvssVector == "" {
					if vec := getStringFromMap(dbSpec, "cvss_vector"); vec != "" {
						cvssVector = vec
					}
				}
				if sev == types.Unknown {
					if dbSev := getStringFromMap(dbSpec, "severity"); dbSev != "" {
						sev = types.NormaliseSeverity(types.Severity(dbSev))
					}
				}
			}
		}

		var published, modified *time.Time
		if v.Published != "" {
			if t, err := time.Parse(time.RFC3339, v.Published); err == nil {
				published = &t
			}
		}
		if v.Modified != "" {
			if t, err := time.Parse(time.RFC3339, v.Modified); err == nil {
				modified = &t
			}
		}

		refs := make([]string, len(v.References))
		for i, ref := range v.References {
			refs[i] = ref.URL
		}

		// Extract CVE ID from aliases first, then references if ID is GHSA-*
		cveID := ""
		if strings.HasPrefix(v.ID, "CVE-") {
			cveID = v.ID
		} else {
			for _, alias := range v.Aliases {
				if a := strings.TrimSpace(alias); strings.HasPrefix(strings.ToUpper(a), "CVE-") {
					cveID = strings.ToUpper(a)
					break
				}
			}
			if cveID == "" {
				cveID = extractCVEFromReferences(v.ID, v.References)
			}
		}

		var fixedVersions []string
		seenFixed := make(map[string]bool)
		matchedAffected := false
		hasAffectedPackage := false
		for _, aff := range v.Affected {
			if aff.Package.Name != "" {
				hasAffectedPackage = true
			}
			if !osvPackageMatches(aff.Package.Name, pkg, ecosystem) {
				continue
			}
			matchedAffected = true
			for _, rng := range aff.Ranges {
				for _, ev := range rng.Events {
					if fv := strings.TrimSpace(ev.Fixed); fv != "" && !seenFixed[fv] {
						seenFixed[fv] = true
						fixedVersions = append(fixedVersions, fv)
					}
				}
			}
		}
		if !matchedAffected && !hasAffectedPackage {
			seenFixed = make(map[string]bool)
			for _, aff := range v.Affected {
				for _, rng := range aff.Ranges {
					for _, ev := range rng.Events {
						if fv := strings.TrimSpace(ev.Fixed); fv != "" && !seenFixed[fv] {
							seenFixed[fv] = true
							fixedVersions = append(fixedVersions, fv)
						}
					}
				}
			}
		}

		vuln := types.Vulnerability{
			ID:            v.ID,
			CVEID:         cveID,
			Summary:       v.Summary,
			Description:   v.Details,
			Severity:      sev,
			CVSSScore:     cvssScore,
			CVSSVector:    cvssVector,
			References:    refs,
			PublishedAt:   published,
			ModifiedAt:    modified,
			Sources:       extractSourcesFromID(v.ID),
			FixedVersions: fixedVersions,
		}

		vulns = append(vulns, vuln)
	}

	return vulns, nil
}

func osvPackageMatches(affectedName, queryPkg string, ecosystem types.Ecosystem) bool {
	if affectedName == "" {
		return false
	}

	if strings.EqualFold(affectedName, queryPkg) {
		return true
	}

	switch ecosystem {
	case types.EcosystemMaven:
		if groupID, artifactID, ok := strings.Cut(queryPkg, ":"); ok {
			if strings.EqualFold(affectedName, groupID+"/"+artifactID) {
				return true
			}
		}
	case types.EcosystemGo, types.EcosystemPackagist, types.EcosystemCargo, types.EcosystemPyPI, types.EcosystemNPM:
		// Exact package name comparison is sufficient after case-folding.
	}

	return false
}

// CheckBatchWithContext queries POST /v1/querybatch in chunks of up to 1,000 packages
// and returns a boolean slice aligned with pkgs indicating which packages have at least
// one OSV advisory hit.
func (c *Client) CheckBatchWithContext(ctx context.Context, pkgs []PackageQuery) ([]bool, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}

	hits := make([]bool, len(pkgs))
	endpoint := c.batchEndpoint()

	for start := 0; start < len(pkgs); start += maxOSVBatchSize {
		end := start + maxOSVBatchSize
		if end > len(pkgs) {
			end = len(pkgs)
		}
		chunk := pkgs[start:end]

		batchReq := QueryBatchRequest{
			Queries: make([]QueryRequest, len(chunk)),
		}
		for i, p := range chunk {
			batchReq.Queries[i].Package.PURL = buildPackagePURL(p.Name, p.Version, p.Ecosystem)
		}

		reqBody, err := json.Marshal(batchReq)
		if err != nil {
			return nil, fmt.Errorf("marshal batch request: %w", err)
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
		if err != nil {
			return nil, fmt.Errorf("create batch request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := c.httpClient.Do(httpReq)
		if err != nil {
			return nil, fmt.Errorf("query OSV batch: %w", err)
		}

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return nil, fmt.Errorf("OSV batch API error: %d %s", resp.StatusCode, string(body))
		}

		var batchResp QueryBatchResponse
		decErr := json.NewDecoder(resp.Body).Decode(&batchResp)
		resp.Body.Close()
		if decErr != nil {
			return nil, fmt.Errorf("decode batch response: %w", decErr)
		}

		if len(batchResp.Results) != len(chunk) {
			return nil, fmt.Errorf("OSV batch response length mismatch: got %d, want %d", len(batchResp.Results), len(chunk))
		}

		for i, res := range batchResp.Results {
			hits[start+i] = len(res.Vulns) > 0
		}
	}

	return hits, nil
}

// BatchQuery queries multiple npm packages via /v1/querybatch pre-filtering and returns
// full vulnerabilities indexed by package@version.
func (c *Client) BatchQuery(pkgs []struct {
	name    string
	version string
}) (map[string][]types.Vulnerability, error) {
	results := make(map[string][]types.Vulnerability, len(pkgs))
	if len(pkgs) == 0 {
		return results, nil
	}

	queries := make([]PackageQuery, len(pkgs))
	for i, pkg := range pkgs {
		queries[i] = PackageQuery{
			Name:      pkg.name,
			Version:   pkg.version,
			Ecosystem: types.EcosystemNPM,
		}
	}

	hits, batchErr := c.CheckBatchWithContext(context.Background(), queries)

	for i, pkg := range pkgs {
		key := fmt.Sprintf("%s@%s", pkg.name, pkg.version)
		if batchErr == nil && i < len(hits) && !hits[i] {
			results[key] = []types.Vulnerability{}
			continue
		}
		vulns, err := c.Query(pkg.name, pkg.version)
		if err != nil {
			vulns = []types.Vulnerability{}
		}
		results[key] = vulns
	}

	return results, nil
}

// CalculateRiskScore computes a risk score based on severity and context.
// Returns a value 0-100.
func CalculateRiskScore(severity types.Severity, inProduction bool) int {
	return CalculateRiskScoreWithDepth(severity, inProduction, 0)
}

// CalculateRiskScoreWithDepth computes risk score with supply chain depth modifier.
// depth: 0 = direct, 1 = transitive (1 level), 2 = deeper, etc.
func CalculateRiskScoreWithDepth(severity types.Severity, inProduction bool, depth int) int {
	baseScore := map[types.Severity]int{
		types.Critical: 90,
		types.High:     70,
		types.Medium:   50,
		types.Low:      20,
	}

	score := baseScore[severity]
	if score == 0 {
		score = 50 // default for unknown severity
	}

	// Boost score if in production
	if inProduction {
		score = (score * 110) / 100
		if score > 100 {
			score = 100
		}
	} else {
		// Reduce score if only in development
		score = (score * 60) / 100
	}

	// Supply chain modifier: reduce score for deeper transitive deps
	// Direct (depth 0): no change
	// Transitive (depth 1+): reduce by 10% per level
	if depth > 0 {
		reduction := 10 * depth
		if reduction > 40 {
			reduction = 40 // cap at 40% reduction
		}
		score = (score * (100 - reduction)) / 100
	}

	return score
}

// ScanGraphVulnerabilities scans all nodes in dependency graph against OSV API.
func (c *Client) ScanGraphVulnerabilities(graph *types.DependencyGraph) error {
	for _, node := range graph.Nodes {
		eco := node.Ecosystem
		if eco == "" {
			eco = graph.Ecosystem
		}
		if eco == "" {
			eco = types.EcosystemNPM
		}

		vulns, err := c.QueryWithEcosystem(node.Name, node.Version, eco)
		if err != nil {
			// Log but continue
			continue
		}

		// Calculate risk scores with depth modifier
		for i := range vulns {
			vulns[i].RiskScore = CalculateRiskScoreWithDepth(
				vulns[i].Severity,
				node.Type == types.Production,
				node.Depth,
			)
		}

		// Store vulnerabilities in node
		node.Vulnerabilities = vulns
	}

	return nil
}

// extractCVSSVectorFromSeverity extracts a CVSS vector string from OSV's standard
// severity array: [{"type": "CVSS_V3", "score": "CVSS:3.1/..."}].
func extractCVSSVectorFromSeverity(sev interface{}) string {
	arr, ok := sev.([]interface{})
	if !ok {
		return ""
	}
	for _, elem := range arr {
		m, ok := elem.(map[string]interface{})
		if !ok {
			continue
		}
		if scoreStr, ok := m["score"].(string); ok && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(scoreStr)), "CVSS:") {
			return strings.TrimSpace(scoreStr)
		}
	}
	return ""
}

// extractSeverity handles different severity formats from OSV API:
// - string: "high"
// - array: ["high"]
// - object: {"cvssv3": {...}}
func extractSeverity(sev interface{}) types.Severity {
	if sev == nil {
		return ""
	}

	switch v := sev.(type) {
	case string:
		// Direct string value
		return types.Severity(v)
	case []interface{}:
		// Array - take first element
		if len(v) > 0 {
			if str, ok := v[0].(string); ok {
				return types.Severity(str)
			}
		}
	case map[string]interface{}:
		// Object - try to extract from common fields
		if cvss, ok := v["cvssv3"]; ok {
			if cvssObj, ok := cvss.(map[string]interface{}); ok {
				if severity, ok := cvssObj["severity"].(string); ok {
					return types.Severity(severity)
				}
			}
		}
		if cvss, ok := v["cvssv2"]; ok {
			if cvssObj, ok := cvss.(map[string]interface{}); ok {
				if severity, ok := cvssObj["severity"].(string); ok {
					return types.Severity(severity)
				}
			}
		}
	}

	return ""
}

// deriveSeverityFromCVSSv2 derives severity level from CVSS v2 score.
// CVSS v2 uses 0-10 scale:
// 0-3.9: Low
// 4.0-6.9: Medium
// 7.0-10.0: High/Critical
func deriveSeverityFromCVSSv2(score float64) types.Severity {
	switch {
	case score >= 9.0:
		return types.Critical
	case score >= 7.0:
		return types.High
	case score >= 4.0:
		return types.Medium
	default:
		return types.Low
	}
}

var cveRegex = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// extractCVEFromReferences extracts CVE ID from OSV references.
// When OSV returns GHSA-* ID, CVE might be in references URLs or IDs.
// Returns CVE ID if found, empty string otherwise.
func extractCVEFromReferences(id string, references []struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}) string {
	// If ID is already a CVE, return it
	if strings.HasPrefix(id, "CVE-") {
		return id
	}

	// Look for CVE pattern in references URLs
	// CVE IDs can appear in URLs like:
	// - https://nvd.nist.gov/vuln/detail/CVE-2024-1234
	// - https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-1234
	for _, ref := range references {
		matches := cveRegex.FindString(ref.URL)
		if matches != "" {
			return matches
		}
	}

	return ""
}

// extractSourcesFromID extracts vulnerability sources based on ID format.
// CVE IDs start with "CVE-"
// GHSA IDs start with "GHSA-" and are GitHub Security Advisories
// Returns a list of detected sources
func extractSourcesFromID(id string) []string {
	sources := []string{"osv"} // OSV is always the aggregator

	if strings.HasPrefix(id, "CVE-") {
		// CVE identifiers come from NVD/MITRE
		sources = append(sources, "nvd", "mitre")
	} else if strings.HasPrefix(id, "GHSA-") {
		// GHSA identifiers are from GitHub
		sources = append(sources, "github")
	}

	return sources
}
