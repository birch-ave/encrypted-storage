## Dropbox
1. Go to https://www.dropbox.com/developers/apps
2. Click "Create app"
3. Choose "Scoped access" → "Full Dropbox" (or "App folder" if you only need a sandboxed folder)
4. Name your app, then click Create app
5. On the app's Settings tab, copy the App key — that's your client ID
6. Under OAuth 2 redirect URIs, add your PWA's redirect URI (e.g. https://yourdomain.com/callback or http://localhost:4200 for local dev)
7. On the Permissions tab, enable the scopes you need (e.g. files.content.write, files.content.read)