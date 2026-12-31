# Files in custody

Custody is for the folders that people must work with and that must not leave the server on one person's word: payroll,
contracts, client data, designs. The files open only inside a room of Arx, for root too, and a copy leaves only when two
other people sign it.

## Set it up

1. Everyone who works with the files, or signs, needs an Arx account with its second factor
   ([manual, 7.12](manual.md#712-arx-account-who-governs-arx-on-this-server)) and self-protection has to be on
   (`sudo arx protect status`).
2. Appoint who signs. Admins and the superadmin sign for operators and subadmins; for what the superadmin asks, two
   custodians: `sudo arx account custodian NAME on`. An account signs 72 hours after its last change of role, mark or
   factors, so do this first. Whoever asks never signs: with the superadmin, that makes three people at least.
3. Close what has the folder open and put it in: `sudo arx custody add /srv/payroll`. If anything is missing, the command
   says what and how to solve it. The folder has to be on a partition or a volume of the server, not inside a mounted
   disk image or on a network disk.
4. If a service reads the folder (the application, your backup, an antivirus that checks files as they are opened),
   declare it: `sudo arx custody reader add SERVICE /srv/payroll`. Two people sign.
5. Look at it: `sudo arx custody status` and `sudo arx doctor`.

## Every day

| You want to | Command |
|---|---|
| Work with the files | `sudo arx custody work`, and `exit` to close the room |
| Take a file out | `sudo arx custody release FILE --reason "…"`, then two other people sign |
| Sign or deny a request | `sudo arx custody approve ID` / `sudo arx custody deny ID` |
| See who did what | `sudo arx custody log` |
| End the custody of a folder | `sudo arx custody remove FOLDER`, then two other people sign |

## What Arx does

- **In the kernel.** Opening a file in custody from anywhere but a room or a declared service gives «Operation not
  permitted». Arx says who tried and with which program.
- **In the room.** Your own user, the folder with reading and writing, the rest of the system read-only, no network, and a
  `/tmp` that goes with the room. A person's terminals show up to 1 MiB per hour and 4 MiB per day
  (`arx custody budget`).
- **On the way out.** The request fixes the content by its sha256. Whoever signs sees the file, its size, who asks and
  why, and signs with a second factor from their own session. The copy is in memory for 15 minutes, for whoever asked.
- **In the log.** Every room, request, signature and delivery goes to the sealed log and to your alert channels. The text
  of the screen is never kept.
- **To loosen it.** With something in custody, turning protection off, removing Arx, installing an older version or opening
  a change window (`arx protect unlock`, `arx protect modules unlock`) takes two signatures as well. To have a folder open again, take it out with `arx custody remove`.
- **Below the files.** The disk they are on, the swap and the kernel's memory can only be read raw by the programs of this
  server that already did when the first folder went into custody. A new one is accepted inside a change window.
- **Declared services.** They read from the moment they start: Arx adds a small systemd drop-in to each one, and takes it
  out when it is no longer declared.
- **If the gate is stopped by force.** What is in custody stays closed, and the gate governs it again when it starts.
  `arx custody status` says how each folder is.
- **In rescue mode, or if the gate does not start.** What is in custody is closed too, and there are no rooms until the gate
  runs. To open it, go on with the normal start (`systemctl default`) or start the gate (`sudo systemctl start arx-gate`), and
  then use a room, or `arx custody remove` with its two signatures.
- **When the server starts.** What is in custody is closed right after the local disks are mounted, before the services of the
  server start; the gate takes it over when it arrives. A declared service that starts early waits for the gate, and reads.
- **When a disk is mounted later.** A folder on a disk that is mounted by hand, or unmounted and mounted again, is closed from
  the moment it is mounted: Arx knows the disk by its identifier, not by the number the kernel gives it. A copy of the disk
  with the same identifier is closed as well.
- **If somebody moves the folder.** It stays closed where it is now, and you get a notice with its new path. Rooms and
  deliveries wait until it is back in its place.

## On btrfs

Custody works on btrfs as on ext4 and XFS, and takes its subvolumes and snapshots into account:

- **Snapshots.** The folder is closed in every snapshot that has it, the ones made before and the ones made later.
  `arx custody add` says in which ones it already is. `btrfs subvolume snapshot` keeps making them.
- **Subvolumes inside the folder** go into custody with it.
- **A subvolume that holds a folder in custody** can be renamed where it is. To move it to another folder, delete it or
  restore the whole system from a snapshot, take the folder out of custody first. The subvolumes next to it, in the same
  folder, are not deleted meanwhile either; keep the snapshots in a folder of their own.
- **Commands that read the tables of the whole disk** (`btrfs subvolume list` and `show`, `btrfs scrub`, `btrfs device
  stats`, `btrfs filesystem show`, `btrfs send`) run from a service that is a reader of every folder in custody on that
  disk. For a monthly scrub, declare its service: `sudo arx custody reader add btrfs-scrub.service /srv/payroll`. `df`,
  `usage`, `balance` and making a snapshot work from any terminal; `usage` may leave out the detail of each device.
- **Snapper** lists, compares and deletes its snapshots through one service, also when its timers or `snapper` in a
  terminal do it: `sudo arx custody reader add snapperd.service /srv/payroll`, for each folder in custody on that disk.
  Restart it once the folder is declared. `arx custody add` shows the command when it finds the service.
- **Timeshift** and other tools started by cron need a service of their own to be declared as a reader: a unit whose
  `ExecStart=` is that command, and a timer instead of the line in cron.
- **If `add` says that a folder cannot be told apart from another one,** it is the top of a subvolume created at the same
  time as others, as installers do. Put a folder inside it in custody, or create it again.

Back up the disk of a folder in custody with a tool that reads files by their path, not by their number as `xfsdump` does,
declared as a reader if the copy has to include the folder.

The whole description is in the [manual, 7.15](manual.md#715-arx-custody-files-people-can-work-with-and-not-take-out-since-013).
