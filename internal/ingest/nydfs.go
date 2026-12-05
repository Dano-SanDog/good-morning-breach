package ingest

import (
	"bytes"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const nydfsIndustryLettersURL = "https://www.dfs.ny.gov/industry_guidance/industry_letters"

func parseNYDFSIndustryLetters(body []byte) (items []Item, received, skipped int, ok bool) {
	document, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, 0, 0, false
	}

	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "table" {
			tableItems, tableReceived, tableSkipped, valid := parseNYDFSTable(node)
			if valid {
				items = append(items, tableItems...)
				received += tableReceived
				skipped += tableSkipped
				ok = true
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	return items, received, skipped, ok
}

func parseNYDFSTable(table *html.Node) (items []Item, received, skipped int, valid bool) {
	var rows []*html.Node
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node != table && node.Type == html.ElementNode && node.Data == "table" {
			return
		}
		if node.Type == html.ElementNode && node.Data == "tr" {
			rows = append(rows, node)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(table)

	headerFound := false
	seen := make(map[string]struct{})
	for _, row := range rows {
		cells := directCells(row, "th")
		if hasNYDFSHeader(cells) {
			headerFound = true
			continue
		}
		if !headerFound {
			continue
		}
		cells = directCells(row, "td")
		if len(cells) < 3 || !hasCybersecurityCategory(nodeText(cells[len(cells)-1])) {
			continue
		}
		received++

		titleNode := firstElement(cells[1], "a")
		if titleNode == nil {
			skipped++
			continue
		}
		title, truncated := normalizeTitleChecked(nodeText(titleNode))
		if title == "" || truncated {
			skipped++
			continue
		}
		link := nydfsArticleLink(attribute(titleNode, "href"))
		published, err := time.Parse("2006-01-02", strings.TrimSpace(nodeText(cells[0])))
		if link == "" || err != nil {
			skipped++
			continue
		}
		if _, duplicate := seen[link]; duplicate {
			skipped++
			continue
		}
		seen[link] = struct{}{}
		published = published.UTC()
		items = append(items, Item{Title: title, CanonicalURL: link, PublishedAt: &published})
	}
	return items, received, skipped, headerFound
}

func directCells(row *html.Node, tag string) []*html.Node {
	var cells []*html.Node
	for child := row.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == tag {
			cells = append(cells, child)
		}
	}
	return cells
}

func hasNYDFSHeader(cells []*html.Node) bool {
	if len(cells) < 3 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(nodeText(cells[0])), "Date Published") &&
		strings.EqualFold(strings.TrimSpace(nodeText(cells[1])), "Subject Matter") &&
		strings.EqualFold(strings.TrimSpace(nodeText(cells[2])), "Category")
}

func hasCybersecurityCategory(value string) bool {
	for _, category := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(category), "Cybersecurity") {
			return true
		}
	}
	return false
}

func firstElement(node *html.Node, tag string) *html.Node {
	if node.Type == html.ElementNode && node.Data == tag {
		return node
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if found := firstElement(child, tag); found != nil {
			return found
		}
	}
	return nil
}

func nodeText(node *html.Node) string {
	var text strings.Builder
	var visit func(*html.Node)
	visit = func(current *html.Node) {
		if current.Type == html.ElementNode && (current.Data == "script" || current.Data == "style") {
			return
		}
		if current.Type == html.TextNode {
			text.WriteString(current.Data)
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(node)
	return text.String()
}

func attribute(node *html.Node, name string) string {
	for _, attr := range node.Attr {
		if attr.Key == name {
			return attr.Val
		}
	}
	return ""
}

func nydfsArticleLink(raw string) string {
	base, _ := url.Parse(nydfsIndustryLettersURL)
	reference, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	link := base.ResolveReference(reference)
	path := link.EscapedPath()
	if link.Scheme != "https" || !strings.EqualFold(link.Hostname(), "www.dfs.ny.gov") ||
		link.User != nil || link.Port() != "" ||
		!(strings.HasPrefix(path, "/industry-guidance/industry-letters/") ||
			strings.HasPrefix(path, "/industry_guidance/industry_letters/")) {
		return ""
	}
	return normalizeLink(link.String())
}
