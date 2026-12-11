# Extension navigateur Akooti

L'extension WXT (Chrome, Edge, Brave MV3 et Firefox MV2) relie votre navigateur à
Akooti avec un modèle **machine d'abord** et un relais **Supabase E2EE en secours**.

## 1. Connexion hybride

1. **Machine locale (prioritaire)** : l'extension parle à l'application Akooti
   ouverte via Native Messaging (`org.akooti.host`, socket Unix local sans port TCP).
   - Enregistrez le manifeste natif avec `akooti native-register`.
   - Créez un jeton dans **Akooti → Accès IA** avec les portées `read_metadata`,
     `blind_fill` et `create_and_fill` (requis pour enregistrer de nouvelles fiches 2FA).
2. **Relais Supabase E2EE (secours)** : si Akooti est fermé ou absent de la machine,
   l'onglet **Connexion** permet de vous authentifier à votre projet Supabase.
   - Le mot de passe maître est demandé à chaque session pour dériver la clé
     (Argon2id) et déchiffrer en mémoire vive (XChaCha20-Poly1305).
   - La clé en RAM est automatiquement effacée après 15 minutes d'inactivité
     (`browser.alarms`) ou au verrouillage manuel.

## 2. Filtrage sous-domaine / domaine

Dans l'onglet **Identifiants**, le sélecteur **Sous-domaine / Domaine** ajuste
le filtrage sur l'onglet actif (en utilisant l'URL principale et les URI associés) :

- **Sous-domaine** : correspondance stricte sur l'hôte exact (`app.exemple.test`),
  sauf règle `domain` explicite sur une URI de la fiche.
- **Domaine** : partage sur le domaine enregistrable (`exemple.test` ↔
  `auth.exemple.test`, gestion des suffixes multi-labels comme `.co.uk`, `.com.fr`)
  en bloquant tout domaine sosie.

## 3. Scan 2FA (TOTP) multi-méthodes

L'onglet **Scanner 2FA** propose quatre approches sans jamais envoyer d'image hors
de votre appareil :

1. **Capture d'écran** : capture l'onglet visible et décode le QR code localement
   avec `jsQR` (thème clair et thème sombre inversé supportés).
2. **Sélectionner zone** : affiche un calque Shadow DOM isolé sur la page pour
   recadrer manuellement le QR code, décode le secret en RAM et rouvre l'aperçu masqué.
3. **Extraction JS** : analyse le DOM local (`a[href^="otpauth://"]`, `<canvas>`,
   `<svg>`, `<img>`, attributs `data-*` et clés Base32 proches de libellés 2FA).
4. **Saisie manuelle** : accepte une clé Base32 ou une URI `otpauth://totp/...` complète
   (algorithmes `SHA1`/`SHA256`/`SHA512`, `6`/`8` chiffres, période personnalisée).

La graine détectée reste masquée (`JBSW••••3PXP`) dans l'interface et peut être
attachée à une fiche existante ou à une nouvelle fiche.

## 4. Passkeys WebAuthn & sécurité maximale

- **Shim isolé avec nonce éphémère** : l'attribut DOM du nonce est détruit dès sa
  lecture dans `webauthn-main.ts`.
- **Clés découvrables et confirmation explicite** : lorsqu'un site appelle
  `navigator.credentials.get` avec `allowCredentials` vide, l'extension demande au
  daemon la liste des passkeys correspondantes et affiche un **sélecteur de compte
  Shadow DOM fermé** — aucune signature silencieuse n'est jamais émise.
- **Vérification utilisateur (`UV`)** : Akooti signe avec `UP=1, UV=0` (mot de passe
  maître sans capteur biométrique). Les cérémonies exigeant `userVerification: "required"`
  sont automatiquement rendues à l'authentificateur du navigateur/OS.
