## OneDrive (Microsoft Entra / Azure AD)
1. Go to https://portal.azure.com/#blade/Microsoft_AAD_RegisteredApps/ApplicationsListBlade
2. Click "New registration"
3. Name it, set Supported account types to "Personal Microsoft accounts only" (or broader if needed)
4. Set the Redirect URI to type SPA with your app's URL (e.g. http://localhost:4200)
5. After creation, copy the Application (client) ID — that's your client ID
6. Under API permissions, add Microsoft Graph → Files.ReadWrite (delegated)