# Nettoyeur Disque

> 🧹 Application Windows gratuite et portable qui libère de l'espace disque en toute sécurité.
> Site de téléchargement dans [`site/`](site/) — déployable sur Render en un clic (`render.yaml` inclus).

## Déployer le site sur Render

1. Pousse ce dépôt sur GitHub
2. Sur [render.com](https://render.com) : **New → Blueprint** (ou **Static Site**), connecte le dépôt
3. Render lit `render.yaml` : le dossier `site/` est servi tel quel, l'exe est téléchargeable depuis la page

---

Application Windows (.exe) qui analyse ton espace de stockage, te conseille quoi supprimer, et supprime en 1 clic — avec double vérification et envoi à la Corbeille.

**Lancer :** double-clic sur `NettoyeurDisque.exe`

## Les 4 onglets

- **✨ Nettoyage intelligent** — analyse en 1 clic les fichiers inutiles sûrs à supprimer : temporaires (> 24 h), caches navigateurs, rapports de plantage, cache Windows Update (> 10 jours), doublons des dossiers personnels, Corbeille. Chaque catégorie affiche l'espace récupérable ; un bouton nettoie tout ce qui est coché (mot de confirmation : `NETTOYER`)
- **🐘 Gros fichiers** — scanne un lecteur entier et affiche le top 300 des fichiers les plus volumineux (≥ 10 Mo), du plus gros au plus petit
- **👯 Doublons** — trouve les fichiers en double/triple exemplaire (contenu identique vérifié par empreinte SHA-256, pas juste le nom). Les copies redondantes sont pré-cochées, l'originale est gardée
- **🎮 Jeux Steam** — liste tous tes jeux Steam avec leur taille réelle, triés du plus gros au plus petit. La désinstallation passe par Steam (propre, réinstallable)

## Sécurités

1. **Fichiers système invisibles** : `C:\Windows`, fichiers de démarrage (`pagefile.sys`, etc.), fichiers avec attribut Système, `AppData\...\Microsoft`, WindowsApps… ne sont jamais affichés ni supprimables
2. **Double vérification** : confirmation avec récapitulatif → puis il faut taper le mot `SUPPRIMER`
3. **Corbeille** : les fichiers ne sont jamais détruits directement — ils vont à la Corbeille, donc récupérables en cas d'erreur

## Recompiler après modification

Lance `build.bat` (utilise le compilateur C# intégré à Windows, aucune installation requise).
