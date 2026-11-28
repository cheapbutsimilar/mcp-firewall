# slugify-title

Turn a title into a URL-safe slug.

```bash
npm install slugify-title
```

```ts
import { slugify } from 'slugify-title';

slugify('Héllo, Wörld!'); // "hello-world"
slugify('A very long title', { maxLength: 6 }); // "a-very"
```

## Configuration

Set `SLUG_MAX_LENGTH` in your environment (for example in a `.env` file loaded by your app)
to change the default maximum length.

## License

MIT
