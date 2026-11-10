# Software update

New NGCorion versions for the virtual appliance, for organisations with internet access and for closed networks. Every package is checked against NGCorion's signature before it is installed; a changed or foreign package is refused. System administrators only, and only with a valid license. The page is under Administration › Backup and software update, tab "Software update".

## Online (with internet access)

1. "Check for new versions" reads the new versions from the NGCorion release server. With "Check every day" this happens by itself and the alert "New NGCorion version available" is raised.
2. "Download" next to the version. An interrupted download continues where it stopped. After the download the package is checked automatically.

## Offline (no internet access)

1. On a computer with internet access, open the release page (its address is on this page) and download the version's `.ngcupd` file.
2. Bring the file to a computer that reaches NGCorion and upload it with "Choose the package file…" (or drop it on the box).

## Installing

1. Under "Packages on this server", next to a package marked "Signature and contents verified", press "Install…".
2. Read what is new and choose "Now" or "At a time". Choose a quiet time: NGCorion stops and restarts (usually 5 to 15 minutes), users are signed out and running audits are interrupted.
3. The steps are shown on the page: checking the signature, backing up the database and settings, loading the new version, putting the new files in place, starting and checking. While NGCorion restarts the page waits and continues by itself.
4. **If the new version does not come up**, the previous one is restored automatically, with its database, and the alert "Software update failed" is raised.

"Cancel the schedule" cancels a scheduled update.

## Going back

After a successful update, "Go back to version …" returns the version, its files and the database to their state before that update. **Everything recorded since (audits, assets, settings) is lost.**

## Notes

| Topic | |
|---|---|
| Order of versions | Versions need not be installed one after the other; every package is complete. A package that needs a base version says so. |
| Disk space | At least three times the package size plus 2 GB must be free; otherwise enlarge the disk (console: Use the whole disk). |
| Docker installation | On an installation on Docker (not the appliance) new versions are shown, but updating follows the admin guide (section 11). |
| Record | Checks, downloads, uploads, installs, cancellations and going back are in the audit trail. |
