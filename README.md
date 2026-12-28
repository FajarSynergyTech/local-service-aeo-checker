# local-service-aeo-checker

Zero-dependency Node.js CLI and library that checks static local-service websites for search and answer-engine discovery hygiene:

- `robots.txt` crawler rules and HTTPS `Sitemap:` declaration
- `llms.txt` Markdown title and canonical HTTPS links
- `.well-known/security.txt` (RFC 9116) `Contact:` and non-expired `Expires:` timestamp
- `index.html` structured data (`application/ld+json` syntax and core Schema.org types)

Maintained by [Fajar Synergy Tech](https://fajarsynergytech.com) under the Apache-2.0 License.

## Usage

```bash
npx aeo-check ./dist
```

Or programmatically:

```js
import { auditStaticDir } from '@fajarsynergytech/local-service-aeo-checker';
const report = auditStaticDir('./dist');
```

## Testing

```bash
npm test
```

## License

Apache-2.0
