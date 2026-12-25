# Isolation de la VM

Le leurre peut exécuter quelques commandes inoffensives dans une vraie machine virtuelle, pour des
réponses exactes. C'est optionnel et désactivé par défaut.

> **État.** Le code a été testé contre des hôtes Proxmox et libvirt simulés, pas contre un vrai. Lancez
> `ssh-ai-honeypot check-isolation` sur le vôtre avant de vous y fier.

## Qui décide

1. L'analyseur dit si la ligne est une seule commande simple : ni tube, ni redirection, ni variable, ni
   `sudo`.
2. Une politique fixe compare ses arguments à une liste de 16 programmes en lecture seule (`lsblk`,
   `lspci`, `dpkg -l`, `systemctl status`...), chacun avec ses options et arguments permis. Tout le reste
   est refusé.
3. Alors seulement, le modèle apprend qu'il peut demander. Il répond par une marque qui ne contient aucune
   commande : il ne peut donc ni en ajouter ni en modifier une.
4. La politique juge à nouveau, vérifie les limites (session, adresse, heure), puis exécute les arguments
   analysés, sans shell, avec un utilisateur sans privilège et des limites de temps, de mémoire et de
   sortie.

Chaque décision est enregistrée et visible dans le tableau de bord. En cas d'échec, le visiteur reçoit une
erreur ordinaire ; la commande ne s'exécute jamais ailleurs.

## Le principe : pas de carte réseau

La VM n'a **aucune interface réseau**. Les commandes passent par l'agent invité de QEMU, sur un canal
série virtuel. Aucune règle de pare-feu à réussir, puisqu'il n'y a rien à filtrer.

Au démarrage, le programme restaure l'instantané et refuse de tourner si tous ces points ne sont pas
prouvés :

- sur l'hyperviseur, pour la VM et son instantané : aucune carte réseau, aucun périphérique transmis,
  aucun dossier partagé, aucun argument QEMU ajouté ;
- dans la VM : seulement l'interface de bouclage, aucune route IPv4 ou IPv6, sept essais de connexion vers
  des adresses publiques et privées bloqués, aucune résolution de nom.

Un contrôle qui ne répond pas compte comme un échec. La partie rapide est refaite avant chaque visiteur ;
si elle échoue, la fonction reste coupée jusqu'au redémarrage.

## Préparer la VM

Faites-le sur un hyperviseur qui ne contient rien de sensible : une évasion de VM, bien que rare,
arriverait là.

1. Créez une petite VM Debian 12 (1 vCPU, 1 Go, 8 Go). Donnez-lui une carte réseau pendant l'installation
   seulement.
2. Installez-la et réglez-la pour qu'elle corresponde à l'identité du leurre : même nom d'hôte, `nginx`,
   `mariadb-server`, `qemu-guest-agent`, `pciutils`. Créez l'utilisateur :
   `useradd -M -s /usr/sbin/nologin sandbox`.
3. N'y mettez ni clé, ni mot de passe, ni fichier personnel. Éteignez-la.
4. **Retirez la carte réseau.** Activez l'agent invité. Démarrez la VM.
5. Prenez un instantané nommé `clean`, avec la mémoire, pour que sa restauration prenne quelques secondes.

### Proxmox

Créez un rôle limité à `VM.Audit`, `VM.PowerMgmt`, `VM.Snapshot.Rollback` et à l'exécution par l'agent
invité (`VM.GuestAgent.Unrestricted` sur Proxmox VE 9, `VM.Monitor` sur la version 8). Donnez-le à un jeton
dédié sur cette seule VM, avec `Sys.Audit` sur le nœud pour suivre les tâches. Les noms des privilèges
changent selon les versions : vérifiez-les dans la documentation de votre hôte.

```bash
HONEY_SANDBOX_ENABLED=1
HONEY_SANDBOX_BACKEND=proxmox
HONEY_PROXMOX_URL=https://pve.example:8006
HONEY_PROXMOX_NODE=pve
HONEY_PROXMOX_VMID=9001
HONEY_PROXMOX_TOKEN_ID=honeypot@pve!sandbox
HONEY_PROXMOX_TOKEN_SECRET=...
HONEY_PROXMOX_CA_FILE=/etc/ssl/pve-root-ca.pem
```

Le leurre doit joindre l'API de Proxmox, qui est sensible : n'autorisez que ce port, depuis cette machine,
et ne placez jamais l'API du côté public.

### libvirt (VPS isolé)

Le VPS doit permettre la virtualisation imbriquée. L'utilisateur qui lance le leurre a besoin d'un accès à
`qemu:///system`, ce qui équivaut à être root sur cette machine : réservez-lui un serveur.

```bash
HONEY_SANDBOX_ENABLED=1
HONEY_SANDBOX_BACKEND=libvirt
HONEY_LIBVIRT_DOMAIN=sandbox
```

### Lequel choisir

Proxmox est le meilleur choix si vous avez un hôte à y consacrer : le leurre ne détient qu'un jeton limité
à une VM. Dans les deux cas, une VM sert un visiteur à la fois ; les autres reçoivent le modèle.

## Vérifier

```bash
ssh-ai-honeypot check-isolation
```

Chaque ligne doit commencer par `ok`. Ajoutez ensuite une carte réseau à une copie de la VM et vérifiez que
la commande échoue : un contrôle qui n'échoue jamais ne prouve rien.
