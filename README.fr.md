# ntlmcbt

[![Tests](https://github.com/forgelab-me/ntlmcbt/actions/workflows/tests.yml/badge.svg)](https://github.com/forgelab-me/ntlmcbt/actions/workflows/tests.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/forgelab-me/ntlmcbt.svg)](https://pkg.go.dev/github.com/forgelab-me/ntlmcbt)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

🇬🇧 [English](README.md) · 🇫🇷 Français

Authentification NTLMv2 pour le client `net/http` de Go. `ntlmcbt.Transport` est un `http.RoundTripper` qui répond
aux défis `WWW-Authenticate: NTLM`, avec MIC et channel binding TLS, et s'utilise sans risque en concurrence.

## Fonctionnalités

- **NTLMv2** avec **MIC**, ou **LMv2** quand le serveur n'envoie pas de timestamp.
- **Channel binding** (`tls-server-end-point`, [RFC 5929](https://www.rfc-editor.org/rfc/rfc5929)) : exigé par les
  serveurs dont l'Extended Protection (EPA) est sur « Required », comme IIS.
- **Sûr en concurrence** : NTLM authentifie une connexion TCP, et le transport garantit que la négociation reste
  sur une seule (voir [Concurrence](#concurrence)).
- Identités `DOMAINE\utilisateur` et UPN, SPN, noms et mots de passe Unicode.
- Identifiants envoyés uniquement aux hôtes autorisés, corps de requête rejoués, annulation par `context`, trace
  de débogage sans secret.
- Une seule dépendance (`golang.org/x/crypto/md4`).

## Installation

```sh
go get github.com/forgelab-me/ntlmcbt
```

Go 1.24+. `golang.org/x/crypto` est épinglé à **v0.31.0** (les versions récentes exigent Go 1.26+ ; le paquet
`md4` n'a pas changé).

## Utilisation

```go
client := &http.Client{
    Transport: &ntlmcbt.Transport{
        Username: `CORP\alice`,                 // ou un UPN : alice@corp.example
        Password: os.Getenv("NTLM_PASSWORD"),
    },
}
resp, err := client.Get("https://intranet.corp.example/")
```

Avec une CA privée, un nombre de connexions borné et NTLM limité à un hôte :

```go
tr := &ntlmcbt.Transport{
    Base:         &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
    Username:     `CORP\alice`,
    Password:     os.Getenv("NTLM_PASSWORD"),
    AllowedHosts: []string{"intranet.corp.example"}, // NTLM uniquement vers cet hôte, même en cas de redirection
    MaxConns:     4,
}
client := &http.Client{Transport: tr, Timeout: time.Minute}
```

Des exemples de l'API sont dans [`example_test.go`](example_test.go) et sur pkg.go.dev. Un programme complet qui
soumet une demande de certificat au Web Enrollment d'AD CS se trouve dans
[`examples/certsrv`](examples/certsrv/main.go).

### Champs de `Transport`

| Champ | Rôle |
|---|---|
| `Base *http.Transport` | Configuration du transport sous-jacent (TLS, proxy, timeouts, `DialContext`…). Cloné par voie. `nil` : clone de `http.DefaultTransport`. |
| `Username`, `Password` | `DOMAINE\utilisateur` ou UPN `utilisateur@domaine.tld`. |
| `Domain` | Domaine à utiliser quand `Username` n'en contient pas (le domaine de `DOMAINE\utilisateur` prévaut). |
| `Workstation` | Nom de poste annoncé. Défaut : nom d'hôte de la machine, en majuscules (il est envoyé au serveur). |
| `SPN` | Nom de service (`MsvAvTargetName`). Défaut : `HTTP/<hôte de l'URL>`. À fixer si l'URL passe par un alias DNS. |
| `AllowedHosts` | Restreint NTLM à ces hôtes (`hôte` ou `hôte:port`) ; les autres requêtes passent sans authentification. |
| `MaxConns` | Nombre maximal de requêtes (donc de connexions) authentifiées simultanées. 0 : illimité. |
| `Debug io.Writer` | Une ligne par échange, **sans secret** (ni mot de passe, utilisateur, jeton, query string, corps). |

Erreurs : `ErrNoCredentials`, `ErrConnectionChanged`, `ErrInvalidChallenge`. Autres exports :
`Transport.CloseIdleConnections` et `ChannelBindingToken(cert) [16]byte` (pour brancher le channel binding dans un
autre client NTLM, par exemple sur LDAPS).

## Channel binding

Quand le serveur applique l'Extended Protection, une preuve NTLM qui ne contient pas un hash du certificat TLS du
serveur est rejetée : l'AV_PAIR `MsvAvChannelBindings` ([MS-NLMP] §2.2.2.1), calculé avec le type de binding
`tls-server-end-point`. Sur IIS, cela se voit ainsi :

```
sc-status 401   sc-win32-status 3221226331      # 0xC000035B = STATUS_BAD_BINDINGS
```

`Transport` ajoute le binding automatiquement en TLS : le hash est SHA-256, SHA-384 ou SHA-512 selon l'algorithme
de signature du certificat (SHA-256 pour MD5, SHA-1 et Ed25519, RFC 5929 §4.1). En HTTP simple, il n'y a pas de
binding. Sur IIS, le réglage est *Authentification → Authentification Windows → Paramètres avancés → Protection
étendue* (Désactivée / Acceptée / Requise).

## Concurrence

NTLM lie l'authentification à la **connexion TCP**, pas à la requête : NEGOTIATE, CHALLENGE et AUTHENTICATE doivent
passer par la même connexion. `Transport` gère donc un ensemble de **voies** :

- une voie est un `http.Transport` cloné de `Base` et limité à **une** connexion, utilisé par **une seule requête à
  la fois** ;
- `httptrace` **vérifie** que l'étape 3 part sur la connexion de l'étape 1 (sinon `ErrConnectionChanged`, après une
  nouvelle tentative) ;
- une voie authentifiée est **réutilisée** sans renégocier (si le serveur oublie l'authentification, la négociation
  est rejouée) ;
- des requêtes concurrentes utilisent des voies distinctes ; `MaxConns` borne leur nombre ;
- les corps de requête sont lus en mémoire pour pouvoir être rejoués. Un corps n'est jamais envoyé avec NEGOTIATE :
  la première requête avec corps d'une voie sert de sonde, donc un serveur qui ne réclame pas NTLM l'exécute une
  seule fois, avec son vrai corps.

Un `Transport` ouvre donc autant de connexions TCP/TLS que de requêtes simultanées. HTTP/2 est désactivé sur les
voies (NTLM ne s'y applique pas).

## Couvert / non couvert

Couvert :

- NTLMv2 avec MIC, ou LMv2 sans timestamp serveur ;
- channel binding `tls-server-end-point` ;
- SPN (`MsvAvTargetName`), `DOMAINE\utilisateur` et UPN, noms et mots de passe Unicode ;
- annulation par `context`, requêtes concurrentes, HTTP/1.1 sur TLS ou en clair.

Non couvert :

- NTLMv1 / LM ;
- signing / sealing ;
- Kerberos et l'enveloppe SPNEGO : le serveur doit proposer le schéma `NTLM` (IIS le fait à côté de `Negotiate`) ;
- channel binding `tls-exporter` ([RFC 9266](https://www.rfc-editor.org/rfc/rfc9266)) ;
- authentification NTLM auprès d'un proxy (`Proxy-Authorization`) ;
- les corps de requête en streaming (ils sont mis en mémoire).

## Sécurité

NTLM est faible par conception (MD4, MD5, HMAC-MD5, pas d'authentification du serveur, relayable) et déprécié par
Microsoft ; ce module ne le rend pas sûr. Préférez Kerberos quand c'est possible.

- Validez toujours le certificat du serveur : le channel binding n'a de sens que sur un TLS authentifié.
- Fixez `AllowedHosts` : une redirection vers un autre hôte ne doit pas déclencher une réponse NTLM, cassable hors
  ligne.
- Le mot de passe n'est conservé qu'en mémoire dans `Transport.Password` ; `Debug` n'écrit aucun secret.

## Dépannage

| Symptôme | Piste |
|---|---|
| `401` à chaque requête | Mauvais mot de passe, utilisateur ou domaine ; SPN différent de `HTTP/<nom de l'URL>` (fixer `SPN`) ; horloge ; compte non autorisé sur le site. Activer `Debug`. |
| `401` avec `sc-win32-status 3221226331` | Channel binding absent ou faux : l'URL doit être en **https**, et le certificat vu par le client doit être celui qui termine TLS sur le serveur (un reverse proxy qui rechiffre le change). |
| `ErrConnectionChanged` | Un intermédiaire ferme la connexion entre deux étapes : NTLM ne peut pas fonctionner à travers lui sans affinité de connexion. |
| Le serveur n'offre que `Negotiate` | Activer le fournisseur `NTLM` côté serveur (SPNEGO n'est pas pris en charge). |

## Tests

- vecteurs officiels [MS-NLMP] §4.2.4 (NTOWFv2, NTProofStr, SessionBaseKey) ;
- valeur du channel binding calculée indépendamment avec `pyspnego` ;
- faux serveur NTLM qui vérifie la preuve NTLMv2/LMv2, le MIC, le channel binding (certificats SHA-256/384/512, RSA,
  ECDSA, Ed25519), le SPN et l'affinité de connexion ;
- concurrence (`-race`), annulation, `MaxConns`, corps rejoués, absence de TLS, noms Unicode ;
- fuzzing des analyseurs de données non fiables du serveur : `FuzzParseChallenge`, `FuzzParseAV`, `FuzzNtlmToken`.

```sh
go test -race ./...
go test -run '^$' -fuzz '^FuzzParseChallenge$' -fuzztime 30s .
```

Les tests s'exécutent contre un faux serveur ; le module n'a pas été testé contre toutes les configurations de
serveur.

## Licence

MIT, voir [LICENSE](LICENSE).
