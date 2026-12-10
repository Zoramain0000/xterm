# ZOMBIE TERMINATE ZERO DAYS

A Vercel-ready React + Vite application with serverless API routes and PostgreSQL persistence.

## Included working modules
- Account registration and login
- Server-side salted password hashing with Node scrypt
- HttpOnly, Secure, SameSite session cookies
- Public community feed (create and read posts)
- Private user task list (create, complete, delete)
- Direct messages between registered usernames
- Private business records (customers, products, orders, invoices)
- Responsive custom dark interface

## Deploy
1. Create a Vercel project and import this folder/repository.
2. Add a Vercel Postgres-compatible database integration to the project and connect it to the deployment. The runtime expects the `POSTGRES_URL` connection variable provided by the integration.
3. Deploy with the included `vercel.json`. Tables are initialized by the API on first request.
4. Open the deployed site and register an account.

## Important production work still required
- Configure rate limiting and email verification before public launch.
- Add CSRF protection and stricter origin validation for state-changing endpoints.
- Add moderation, reporting, abuse prevention, data export/deletion and retention controls.
- Add object storage before enabling file uploads. The Files section intentionally reports that storage is not connected.
- Add a vetted end-to-end encrypted messaging protocol before advertising messages as end-to-end encrypted. Current messages are private to authenticated accounts at the application layer, but are stored server-side in plaintext.
- Add payment processing only after selecting a provider and implementing its verified webhook flow.
- Add automated tests, monitoring, backups and privacy/legal pages.

No external AI API key is required by the included core modules. AI features are not advertised as active until an actual model provider is connected.
