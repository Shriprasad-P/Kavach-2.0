# Firebase authentication handoff

Firebase Authentication is integrated. This repository includes the browser email/password flow, verified-email enforcement, server-side ID-token verification, Firebase configuration placeholders, and Firestore rules for per-user preferences. The client must connect the app to a Firebase project they control before sign-in can be used.

## Client project setup

1. Create or select the client's Firebase project and register a Web app.
2. Enable **Authentication → Sign-in method → Email/Password**, or deploy the checked-in provider configuration after selecting the client's project:

   ```sh
   npx -y firebase-tools@latest login
   npx -y firebase-tools@latest deploy --only auth --project <project-id>
   ```

   Review the Firebase project and deployment target before running this command.
3. Add the development host (for local work, `localhost`) under **Authentication → Settings → Authorized domains**. Add the client's deployed host before deployment.
4. If the app should sync model and review preferences, create the default Firestore database and deploy this repository's `firestore.rules` with `npx -y firebase-tools@latest deploy --only firestore:rules --project <project-id>`. Firestore is optional for authentication; it stores preferences only.
5. Copy `.env.example` to `.env` and fill the required Web app values from Firebase project settings:

   ```dotenv
   FIREBASE_PROJECT_ID=<project-id>
   FIREBASE_API_KEY=<web-api-key>
   FIREBASE_AUTH_DOMAIN=<project-id>.firebaseapp.com
   FIREBASE_APP_ID=<web-app-id>
   ```

   `FIREBASE_STORAGE_BUCKET`, `FIREBASE_MESSAGING_SENDER_ID`, and `FIREBASE_MEASUREMENT_ID` are optional in this application. No service-account key is required for the current server-side ID-token verification flow.

6. Keep `.env` out of Git and provide config values through the client's approved secrets/configuration channel. Keep `KAVACH_LOCAL_SCAN_BYPASS=false` and restart the app after changing configuration.
7. Start Kavach with `npm start`. Confirm the auth controls are enabled, create a development account, verify its email, sign in, and confirm a protected API request succeeds. Confirm a request without a Firebase ID token receives `401`.

## Current authentication behavior

- New accounts receive an email verification link. Unverified accounts cannot sign in to the workspace.
- The browser stores the Firebase session for the current tab session and sends ID tokens to Kavach's local server.
- The server verifies tokens with Firebase Admin and scopes reports and repair jobs to the verified Firebase UID.
- Firestore contains only `fieldnoteProfiles/{uid}` preferences. The included rules allow a verified user to read and update their own valid preferences document; other documents are denied.
- Scanning, reports, repair proposals, approvals, and saved review access require authentication when the local scan bypass is off.

## Handoff boundary

The repository is ready for the client to connect their Firebase project. Firebase project creation, ownership, authorized domains, production email configuration, and production credentials remain client-managed. Do not commit a populated `.env` or a Firebase service-account key.
