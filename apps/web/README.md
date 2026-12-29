# ghostlinux.dev

The web app at ghostlinux.dev, which serves the ghostlinux website. This also serves as the ghostlinux updates server at updates.ghostlinux.dev though that may be split out at some point to a separate simpler server.

It uses no database and just serves some static pages.

## Writing a post

Add a Markdown file to `src/pages/views/blog`. Its name is its date and its address: `2026-12-19-why-no-ssh.md` is dated December 19, 2026 and served at `/blog/why-no-ssh`. It starts with its details:

```
---
title: Linux without SSH
description: One or two sentences, for search engines and link previews.
---
```

`link` is optional, and sets the text of the home page's link to the post if it differs from the title. The app adds the heading and the date, puts the newest post first, and lists the post on the blog page and in `feed.xml`, `sitemap.xml` and `llms.txt`. The home page lists the newest 10. Tables and lists of terms can be written in Markdown: see [the Go CVEs post](src/pages/views/blog/2026-12-12-recent-go-cves.md) for both. Use HTML for what Markdown can't say, such as a paragraph with a class.

Run `make run` and reload the browser to see each edit. A deployed site serves the files built into it.

## Logs

Each request for the home page, the blog page or a post is sent to an external [logging service](https://louderlogs.com). Other requests, such as those for assets and update files, are not logged.