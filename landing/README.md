# PQ-TLS Server Landing Page

This directory contains the project's landing page, one static HTML file.

## Files

| File | Purpose |
|------|---------|
| `index.html` | Single-page landing page (dark theme, Axeni-inspired) |

## Deployment

### Option 1: GitHub Pages

Push the contents of this directory to a `gh-pages` branch:

```bash
git subtree push --prefix landing origin gh-pages
```

Configure GitHub Pages in the repository settings to serve from the `gh-pages` branch. GitHub Pages then serves it at:

```
https://vamshikrishnaDoddikadi.github.io/pq-tls-server/
```

### Option 2: Custom Domain

1. Register a domain
2. Point its DNS A records to the GitHub Pages IPs (or your own server):
   ```
   185.199.108.153
   185.199.109.153
   185.199.110.153
   185.199.111.153
   ```
3. Add a `CNAME` file that contains the domain name
4. Configure in GitHub Pages settings

### Option 3: Self-Host

```bash
# In this directory: serve it with any static file server, for example nginx
docker run -p 80:80 -v $(pwd):/usr/share/nginx/html:ro nginx:alpine
```
