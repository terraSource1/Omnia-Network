# YARA rule bundle: attribution

Only the folders listed in `RULE_SOURCES` (`backend/src/malware_engine.rs`) are loaded. Each file below was
checked for a licence that allows commercial use; GPL and non-commercial (CC BY-NC) rules are never added.

## reversinglabs/: ReversingLabs YARA rules

- Source: https://github.com/reversinglabs/reversinglabs-yara-rules (commit e0a0be54aa1e11ccfd6854e4f19e9476f328fd84, 2025-11-03)
- Licence: MIT (Copyright (c) 2020 ReversingLabs), full text in `reversinglabs/LICENSE`. The rule files carry no
  header of their own; the repository licence (README: "licensed under the MIT License") covers them.
- Imported 2026-11-03: categories backdoor, downloader, exploit, infostealer, ransomware, rootkit, trojan, virus
  (308 files, one rule each). Left out: `pua/` (potentially unwanted software, not malware) and
  `certificate/` (signer blocklist; the file itself warns about false positives on re-signed files).
- Files are unmodified (CRLF line endings kept).

| File | Source | Licence |
|---|---|---|
| `reversinglabs/backdoor/ByteCode.MSIL.Backdoor.AgentRacoon.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/ByteCode.MSIL.Backdoor.AsyncRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/ByteCode.MSIL.Backdoor.LimeRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/ByteCode.MSIL.Backdoor.Menorah.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/ByteCode.MSIL.Backdoor.NjRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/ByteCode.MSIL.Backdoor.OrcusRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/ByteCode.MSIL.Backdoor.ResolverRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/ByteCode.MSIL.Backdoor.Veaty.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.AutoColor.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.BPFDoor.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.ChaosRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.GTPDOOR.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.GobRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.Krasue.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.Linodas.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.NoodRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.PondRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.PygmyGoat.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.Sshdinjector.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Backdoor.WolfsBane.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Linux.Trojan.ChinaZ.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Win32.Backdoor.Konni.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Win64.Backdoor.BackConnect.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Win64.Backdoor.EggStremeFuel.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Win64.Backdoor.Konni.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Win64.Backdoor.Minodo.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Win64.Backdoor.MiyaRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Win64.Backdoor.SideTwist.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Win64.Backdoor.Voldemort.yara` | ReversingLabs | MIT |
| `reversinglabs/backdoor/Win64.Backdoor.wmRAT.yara` | ReversingLabs | MIT |
| `reversinglabs/downloader/Win32.Downloader.dlMarlboro.yara` | ReversingLabs | MIT |
| `reversinglabs/exploit/Win32.Exploit.CVE20200601.yara` | ReversingLabs | MIT |
| `reversinglabs/infostealer/ByteCode.MSIL.Infostealer.GomorrahStealer.yara` | ReversingLabs | MIT |
| `reversinglabs/infostealer/Win32.Infostealer.LumarStealer.yara` | ReversingLabs | MIT |
| `reversinglabs/infostealer/Win32.Infostealer.MultigrainPOS.yara` | ReversingLabs | MIT |
| `reversinglabs/infostealer/Win32.Infostealer.ProjectHookPOS.yara` | ReversingLabs | MIT |
| `reversinglabs/infostealer/Win32.Infostealer.StealC.yara` | ReversingLabs | MIT |
| `reversinglabs/infostealer/Win64.Infostealer.Daolpu.yara` | ReversingLabs | MIT |
| `reversinglabs/infostealer/Win64.Infostealer.Skuld.yara` | ReversingLabs | MIT |
| `reversinglabs/infostealer/Win64.Infostealer.WeaselStore.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Apis.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.ChupaCabra.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Cring.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Dusk.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.EAF.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Eternity.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Fantom.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.GhosTEncryptor.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Ghostbin.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.GoodWill.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.HarpoonLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Hog.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Invert.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Janelle.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Khonsari.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.McBurglar.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Moisha.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Namaste.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Oct.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Pacman.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.PoliceRecords.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Povlsomware.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Retis.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.TaRRaK.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Thanos.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.TimeCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.TimeTime.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.Venom.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.WildFire.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.WormLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/ByteCode.MSIL.Ransomware.ZeroLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Bytecode.MSIL.Ransomware.CobraLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Linux.Ransomware.GwisinLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Linux.Ransomware.Helldown.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Linux.Ransomware.KillDisk.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Linux.Ransomware.LuckyJoe.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Linux.Ransomware.RedAlert.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.5ss5c.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.ASN1Encoder.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Acepy.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Afrodita.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Ako.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Alcatraz.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.AnteFrigus.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Archiveus.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Armage.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Atlas.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Avaddon.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.AvosLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BKRansomware.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Babuk.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BadBlock.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Badbeeteam.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Balaclava.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Bam2021.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BananaCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BandarChor.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BitCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BlackBasta.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BlackCat.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BlackMoon.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Blitzkrieg.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BlueLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.BrainCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Buran.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.ChiChi.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Cicada3301.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Cincoo.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Clop.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Conti.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Cryakl.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Crypmic.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Crypren.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.CryptoBit.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.CryptoFortress.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.CryptoJoker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.CryptoLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.CryptoWall.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Crysis.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Cuba.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.CyberVolk.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.DMALocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.DMR.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.DarkSide.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.DearCry.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Defray.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Delphimorix.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.DenizKizi.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.DesuCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Dharma.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.DirtyDecrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.District.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.DogeCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Dragon.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Dualshot.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Elpaco.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Encoded01.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Erica.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.FCT.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.FLKR.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.FarAttack.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.FenixLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Ferrlock.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Flamingo.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.FuxSocy.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.GPGQwerty.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.GandCrab.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.GarrantyDecrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Gibon.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.GlobeImposter.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Gomer.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Good.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Gpcode.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.GusCrypter.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.HDDCryptor.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.HDMR.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.HakunaMatata.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Henry.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.HentaiOniichan.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Hermes.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Horsedeal.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.HowAreYou.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.HydraCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.IFN643.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.InfoDot.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.JSWorm.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Jamper.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Jemd.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Jormungand.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.JuicyLemon.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Kangaroo.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.KawaiiLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.KillDisk.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Knot.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Kovter.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Koxic.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Kraken.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Ladon.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.LeChiffre.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.LockBit.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Lolkek.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.LooCipher.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Lorenz.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.MRAC.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.MZP.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Mafia.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Magniber.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Major.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Makop.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Maktub.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Marlboro.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.MarsJoke.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Matsnu.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.MedusaLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Meow.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Monalisa.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Montserrat.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Motocos.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.MountLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.NB65.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.NanoLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Nefilim.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Nemty.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Networm.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.NotPetya.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Oni.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.OphionLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Ouroboros.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Outsider.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.PXJ.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Paradise.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Pay2Key.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Petya.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Plague17.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.PrincessLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Prometey.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.RagnarLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Ragnarok.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Ransoc.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.RansomPlus.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Ransomexx.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Redeemer.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.RegretLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.RetMyData.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Reveton.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Revil.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Rokku.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Ryuk.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Sage.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Sanwai.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Sarbloh.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Satan.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Satana.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Saturn.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Sepsis.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Serpent.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.SevenSevenSeven.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.ShadowCryptor.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Sherminator.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Sifrelendi.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Sifreli.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Sigrun.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Skystars.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Spora.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.TBLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.TargetCompany.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.TechandStrat.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.TeleCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Termite.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Teslacrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Teslarvng.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Thanatos.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.TorrentLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.VHDLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.VanHelsing.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.VegaLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Velso.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.WannaCry.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.WaspLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Wastedlocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.WinWord64.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.WsIR.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Xorist.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Zeoticus.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Zeppelin.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.ZeroCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Zhen.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win32.Ransomware.Zoldon.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Ako.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Albabat.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.AntiWar.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.AwesomeScott.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.BlackBasta.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Cactus.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Curator.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.DST.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.HermeticRansom.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.HotCoffee.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Nokoyawa.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Pandora.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.RedRoman.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Rook.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.SeedLocker.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Seth.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Solaso.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Vovalex.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Warlock.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.WhiteBlackCrypt.yara` | ReversingLabs | MIT |
| `reversinglabs/ransomware/Win64.Ransomware.Wintenzz.yara` | ReversingLabs | MIT |
| `reversinglabs/rootkit/Linux.Rootkit.Pumakit.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Linux.Trojan.AcidRain.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Linux.Trojan.BiBiWiper.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Win32.Trojan.BiBiWiper.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Win32.Trojan.CaddyWiper.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Win32.Trojan.Dridex.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Win32.Trojan.Emotet.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Win32.Trojan.HermeticWiper.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Win32.Trojan.IsaacWiper.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Win32.Trojan.PathWiper.yara` | ReversingLabs | MIT |
| `reversinglabs/trojan/Win32.Trojan.TrickBot.yara` | ReversingLabs | MIT |
| `reversinglabs/virus/Linux.Virus.Vit.yara` | ReversingLabs | MIT |
| `reversinglabs/virus/Win32.Virus.Awfull.yara` | ReversingLabs | MIT |
| `reversinglabs/virus/Win32.Virus.Cmay.yara` | ReversingLabs | MIT |
| `reversinglabs/virus/Win32.Virus.DeadCode.yara` | ReversingLabs | MIT |
| `reversinglabs/virus/Win32.Virus.Elerad.yara` | ReversingLabs | MIT |
| `reversinglabs/virus/Win32.Virus.Greenp.yara` | ReversingLabs | MIT |
| `reversinglabs/virus/Win32.Virus.Mocket.yara` | ReversingLabs | MIT |
| `reversinglabs/virus/Win32.Virus.Negt.yara` | ReversingLabs | MIT |

## malpedia/: Malpedia YARA-Signator rules

- Source: https://github.com/malpedia/signator-rules (commit c252249801c8d67c4ce51ce86a67905700837c4c, 2026-09-28,
  release 2026-09-17), the same rules as the Malpedia API call `api/get/yara/auto/zip`.
- Authors: Felix Bilstein (YARA-Signator), Malpedia / Fraunhofer FKIE (https://malpedia.caad.fkie.fraunhofer.de/).
- Licence: CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/), which allows commercial use with attribution
  and share-alike for changed rules; notice in `malpedia/LICENSE.md`. Each file carries
  `malpedia_license = "CC BY-SA 4.0"`.
- TLP: every file carries `malpedia_sharing = "TLP:WHITE"` (checked by `backend/tests/malware_feeds_s5.rs`); no
  TLP:GREEN/AMBER material from Malpedia's members-only area is included. (The general Malpedia website content is
  CC BY-NC-SA 3.0; that licence does not apply to these rules, which the repository releases under CC BY-SA 4.0.)
- Imported 2026-11-03: all 1688 files of the release (one rule each, 1679 Windows,
  9 Linux/ELF families), unmodified. Each one compiles with yara-x (same test).
- The rules were generated from unpacked code and memory dumps: they recognise the family in unpacked files, a packed
  file on disk may not match.

| File | Source | Licence |
|---|---|---|
| `malpedia/elf.babuk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/elf.bashlite_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/elf.blackcat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/elf.gobrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/elf.hideandseek_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/elf.mirai_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/elf.nosedive_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/elf.persirai_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/elf.satori_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.3cx_backdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.5t_downloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.7ev3n_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.8base_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.8t_dropper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.9002_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.abaddon_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.abcsync_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.absentloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.acbackdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.acehash_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.acidbox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.acr_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.acridrain_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.acronym_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.action_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.adaptix_c2_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.adhubllka_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.adkoob_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.advisorsbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.adylkuzz_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.afrodita_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.agendacrypt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.agent_btz_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.agfspy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ahtapot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.akdoortea_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.akira_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.albaniiutas_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.alice_atm_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.alina_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.allaple_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.alma_communicator_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.alma_locker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.alpc_lpe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.alphanc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.alreay_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.alureon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.amadey_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.amtsol_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.anatova_ransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.anchor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.anchormtea_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.andardoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.andromeda_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.andromut_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.anel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.animate_clipper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.aperetif_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.apocalipto_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.apocalypse_ransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.apollo_shadow_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.apple_chris_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.applejeus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.appleseed_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.arcane_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.archer_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.arefty_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.aresloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ariabody_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.arik_keylogger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.arkei_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.artfulpie_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.artra_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ascentloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ashen_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.asprox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.asruex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.astarion_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.astralocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.atharvan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ati_agent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.atlantida_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.atlas_agent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.atlas_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.atmii_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.atmitch_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.atmosphere_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.atmspitter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.atomsilo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.attor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.aukill_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.aurastealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.auriga_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.aurora_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.avaddon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.avast_disabler_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.avcrypt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ave_maria_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.aveo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.avos_locker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.avrecon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.avzhan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ayegent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.aytoke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.azorult_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.azov_wiper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.babar_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.babuk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.babylon_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.babyshark_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bachosens_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.backbend_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.backconfig_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.backspace_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.backswap_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.badaudio_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.badcall_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.badencript_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.badflick_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.badhatch_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.badnews_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bagle_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.balkan_door_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bamital_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.banatrix_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bandit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bandook_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bangat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.banjori_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bankshot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.banpolmex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bart_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.batchwiper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.batel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bazarbackdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bbsrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.beardshell_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.beast_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.beatdrop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bedep_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bee_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.beepservice_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bernhardpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bert_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.betabot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bh_a006_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bhunt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bibi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bid_ransomware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.billgates_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.birdcall_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.biscuit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bistromath_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bit_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bitsloth_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bitsran_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bitter_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bka_trojaner_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blackbasta_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blackbyte_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blackcat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blackcoffee_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blackenergy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blacklotus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blackmagic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blackmatter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blackpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blackshades_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blacksoul_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blacksuit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bleachgap_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blind_edr_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blindingcan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.blister_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bluehaze_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bluelight_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bluenoroff_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.boatlaunch_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.boaxxe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bohmini_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.boldmove_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bolek_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bookcodesrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bootwreck_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.boryptgrab_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bottomloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bouncer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.boxcaon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bqtlock_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.brambul_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bravonc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.brbbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.breach_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.breakthrough_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bredolab_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.broler_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.broomstick_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bruh_wiper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.brute_ratel_c4_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.brutpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bs2005_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.btcware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bubblewrap_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.buer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bughatch_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.buhtrap_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bumblebee_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bundestrojaner_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bunitu_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.bunnyloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.burnbook_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.buterat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.buzus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.byeby_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.c0d0so0_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.c2looper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cabart_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cactus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.caddywiper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cadelspy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.calmthorn_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cameleon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.campoloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.carbanak_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.carberp_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.careto_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cargobay_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.carrotball_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.carrotbat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.casper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.catb_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.catchamas_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ccleaner_backdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ceeloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cerber_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cerbu_miner_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chainshot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chairsmack_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chaperone_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.charon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chches_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cheesetray_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cherry_picker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chewbacca_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chinad_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chinotto_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chinoxy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chir_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chiser_client_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chrgetpdsi_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chrysalis_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.chthonic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cicada3301_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cinobi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.citadel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.clambling_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.classfon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.client_maximus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.clipog_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.clop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cloud_duke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cloudburst_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cloudeye_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cloudwizard_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cmsbrute_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cmstar_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cobalt_strike_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cobint_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cobra_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cohhoc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.coinminer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.colibri_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.collection_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.collectorgoomba_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.colony_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.combos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.comebacker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.comlook_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.common_magic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.compfun_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.computrace_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.concealment_troy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.conficker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.confucius_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.conti_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.contopee_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cookiebag_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.corebot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.coredn_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.coreshell_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cornflake_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.coronavirus_ransomware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cosmicduke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cotx_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cova_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.covid22_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crackedcantil_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cradlecore_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.credraptor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crenufs_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crosswalk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.croxloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cruloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crutch_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crylocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crypmic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crypt0l0cker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cryptbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cryptic_convo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crypto_fortress_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cryptolocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cryptoluck_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cryptomix_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cryptoshield_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cryptoshuffler_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cryptowall_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.crytox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cuba_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cuegoe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cueisfry_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cur1_downloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.curator_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.curlback_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cutwail_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.cycbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dadjoke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dadstache_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dairy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.danabot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.danbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.danderspritz_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.daolpu_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkbit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkcloud_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkdew_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkme_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkmegi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkmoon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkpink_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkpulsar_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkshell_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkside_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darktequila_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkvision_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.darkvnc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.daserf_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.data_exfiltrator_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.datper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.daxin_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ddkeylogger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ddkong_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.deadwood_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.deathransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.decaf_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.deepdata_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.deeppost_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.defendnot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.defray_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.deltas_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.deltastealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dented_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.deputy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.deputydog_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.derohe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.derusbi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.devilstongue_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.devopt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dexbia_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dexter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dharma_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.diavol_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.diceloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dimnie_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dinodas_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dircrypt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.disk_knight_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dispcashbr_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dispenserxfs_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.disttrack_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.divergent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.diztakun_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dizzyvoid_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dlrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dma_locker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dmsniff_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dnespy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dnschanger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dnspionage_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dnwipe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dohdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.domino_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.donex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.donot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.doorme_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.doplugs_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.doppeldridex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.doppelpaymer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dorkbot_ngrbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dorshel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.doubleback_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.doublefantasy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.doublefinger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.doublepulsar_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.downdelph_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.downeks_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.downex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dpapi_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dragonbreath_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dragonforce_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dramnudge_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dratzarus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dreambot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dridex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dripion_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dropshot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dtrack_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dubrute_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.duqu_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dustman_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dustpan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dusttrap_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dusty_hammock_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.duuzer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dyepack_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dynowiper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.dyre_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.eagerbee_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.earthworm_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.echo_gather_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.edam_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.eddiestealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.edr_freeze_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.edr_silencer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ehdevel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.electric_powder_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.electricfish_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.elirks_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.elise_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.emdivi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.emotet_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.enfal_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.enigma_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.entryshell_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.epsilon_red_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.equationdrug_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.erbium_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.erebus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.eternal_petya_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.etumbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.evilbunny_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.evilconwi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.evilgrab_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.evilpony_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.exaramel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.excalibur_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.expiro_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.explosive_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.eyservice_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fakerean_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.faketc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fakeword_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fancyfilter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fanny_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.farseer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fast_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fatal_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fatduke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fct_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.feed_load_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.felismus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fengine_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.feodo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fickerstealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fickle_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.final1stspy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.findpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.finfisher_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fireball_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.firechili_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fishmaster_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fk_undead_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.flagpro_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.flame_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.flash_develop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.flashflood_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.flawedammyy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.flawedgrace_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.floki_bot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.flowershop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.floxif_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.flusihoc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.flying_dutchman_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.foalshell_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fobber_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fog_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fonix_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.forest_tiger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.formbook_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.former_first_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.freenki_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.friedex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.frozenhill_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fudmodule_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fullmetal_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.funksec_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.funny_dream_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.furtim_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fusiondrive_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fuwuqidrama_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.fuxsocy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gacrux_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gameover_dga_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gameover_p2p_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gamotrol_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gandcrab_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gaudox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gazer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gcleaner_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gcman_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gearshift_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.geckostealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gemcutter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.geminiduke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gentlemen_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.get2_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.getmail_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.getmypass_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gh0sttimes_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ghole_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ghost_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ghost_secret_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ghostemperor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ghostsocks_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gibberish_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.giftedcrook_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.glasses_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.glassrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.glitch_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.global_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.globeimposter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.glooxmail_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.glupteba_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.go_red_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.godzilla_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.goggles_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gold_dragon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.goldbackdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.goldenspy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.goopic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gooseegg_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gootkit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gophe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gopuram_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gotohttp_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.govrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gozi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gpcode_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grabbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.graftor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grager_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grapeloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.graphdrop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.graphical_neutrino_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.graphican_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.graphite_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.graphsteel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grateful_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gratem_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grayrabbit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grease_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.green_dispenser_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.greenshaitan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.greetingghoul_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grey_energy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grillmark_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grimagent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grimplant_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.grok_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ground_peony_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gsecdump_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gspy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gtpdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.guidloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gunra_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.gup_proxy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.h1n1_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hackbrowserdata_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hacksfase_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.halfrig_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hamweq_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hancitor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hardrain_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.harnig_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.havex_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.havoc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hawkball_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hawking_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hazy_load_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hdmr_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.headertip_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.helauto_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hellokitty_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.helminth_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.heloag_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hemigate_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.heriplor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hermes_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hermes_ransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hermeticwiper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hermeticwizard_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.herpes_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hesperbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.heyoka_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hi_zor_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.highnote_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hikit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.himan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.himera_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hive_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hlux_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hodur_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.holerun_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.homefry_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hookinjex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hopeless_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hoplight_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hopscotch_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.horus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hotcroissant_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hotwax_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.htbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.htprat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.htran_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.http_troy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.httpbrowser_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.httpdropper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.httpsuploader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hui_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hunter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hunters_international_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.huskloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hyperbro_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hyperssl_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.hzrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ice_cache_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ice_event_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ice_ix_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.icedid_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.icedid_downloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.icefog_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.icexloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.icondown_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.iconic_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.iisniff_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.iispy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.imprudentcook_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.inc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.industrial_spy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.industroyer2_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.industroyer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.infy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.innaput_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.interception_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.invisimole_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ironhalo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ironwind_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.isaacwiper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.isfb_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ismagent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ismdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.isr_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.isspace_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jackpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jaff_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jaku_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jasus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jelus_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jessiecontea_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jfmbackdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jimmy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jinxloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jlorat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.joanap_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.joao_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jolob_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jripbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jssloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.juicy_potato_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.jupiter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kagent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kamasers_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kaolin_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kapeka_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.karagany_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kardonloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.karius_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.karma_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.karsto_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kasperagent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.katz_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kazuar_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kazyloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kdcsponge_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kegotip_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kelihos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kerrdown_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ketrican_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ketrum_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.keyboy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.keyhole_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.keylogger_apt3_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.keymarble_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kgh_spy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.khrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kikothac_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.killada_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.killav_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.killdisk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kimjongrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kimsuky_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kingminer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kins_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kivars_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kiwistealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kk_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kleptoparasite_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.klrd_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.knight_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.knot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.koadic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.koiloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.komprogo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.konni_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.koobface_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.korlia_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kpot_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.krbanker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.krdownloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kronos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ksl0t_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ktlv_door_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kuaibu8_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kugelblitz_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kuluoz_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kurton_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kutaki_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.kwampirs_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lalia_ransomware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lambert_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lambload_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.laplas_shell_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.latentbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.latrodectus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.laturo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lazardoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lazarloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lazarus_killdisk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.laziok_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lcpdot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ldr4_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.leash_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lechiket_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ledgerchecker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lemonduck_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.leouncia_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lethic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lightbunny_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lightlesscan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lightneuron_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lightrail_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lightwork_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lilith_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.linseningsvr_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.listrix_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.liteduke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lobshot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lock_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lockbit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lockergoga_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lockfile_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.locky_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.locky_decryptor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lodeinfo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.logpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.logtu_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.loki_mythic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lokipws_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lolsnif_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.longwatch_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lookback_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lorenz_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lotuslite_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.loup_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lowball_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lowkey_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lowzero_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lpeclient_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.luca_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lucidpawn_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lumar_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lumma_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lunchmoney_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lurk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lynx_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.lyposit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.m0yv_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.madmax_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.magala_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.maggie_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.magic_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.magniber_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mail_o_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mailto_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.makadocs_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.makloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.makop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.makop_ransomware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.maktub_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.malumpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mangzamel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.manitsme_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.manjusaka_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.maoloa_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mapiget_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.marap_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mariposa_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mars_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.maskgramstealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.masol_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.matanbuchus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.matrix_banker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.matryoshka_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.matsnu_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.maudi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.maui_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mayberobot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.maze_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mbrlock_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mbrlocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mebromi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mechanical_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mediapi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.medusa_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.medusa_http_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.medusalocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.meduza_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.megacortex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.megumin_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.meltingclaw_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.meow_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.merdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mespinoza_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.metadatabin_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.metaencryptor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.metastealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.meterpreter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mewsei_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mgbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.miancha_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.micrass_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.microbackdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.microcin_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mikoponi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.milkmaid_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.milum_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mim221_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mimic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mimikatz_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mindware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.miniasp_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.minibike_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.miniblindingcan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.minibrowse_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.minibus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.minifast_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.minipocket_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.minitypeframe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mirage_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.miragefox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mirai_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mirrorkey_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.misfox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.misha_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mistcloak_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mistpen_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.miuref_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.miya_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mltbackdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mm_core_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mmon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mocton_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mofksys_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.moker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mokes_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mole_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.molerat_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.monero_miner_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mongall_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.montysthree_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.moonbounce_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.moontag_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.moonwalk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.moonwind_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.moriagent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.moriya_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.morpheus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mortalkombat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mortis_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.morto_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mosaic_regressor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mosquito_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mount_locker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.moure_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mozart_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mpkbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mqsttang_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mrac_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mrdec_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mulcom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.multigrain_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.murkytop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.murofet_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mutabaha_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mydogs_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mydoom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mykings_spreader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mylobot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.mystic_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nabucur_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nachocheese_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nagini_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.naikon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nailao_locker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.naplistener_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.narilam_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nautilus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.navrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ncctrojan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.neconyd_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.necurs_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.neddnloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nefilim_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nemim_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nemty_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nestegg_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.net_star_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.neteagle_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.netkey_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.netrepser_keylogger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.netspy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.netsupportmanager_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nettraveler_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.netwire_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.neutrino_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.neutrino_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nevada_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.new_ct_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.newbounce_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.newcore_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.newpass_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.newposthings_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.newsreels_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nexster_bot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ngioweb_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nightclub_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nightdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nighthawk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nightledger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nightshade_c2_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nightsky_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nikihttp_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nikitear_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nim_blackout_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nimbo_c2_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nimgrabber_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nimplant_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nimrev_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ninerat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nitlove_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nitol_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nitrogen_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nitrogen_ransomware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.no_justice_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nocturnalstealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nokki_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nokoyawa_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.norobot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nosu_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.noxplayer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nozelesn_decryptor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nspx30_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ntospy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nullmixer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nvisospit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nymaim2_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.nymaim_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.oatboat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.obscene_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.observer_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.oceansalt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.october_seventh_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.octowave_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.oddjob_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.oderoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.odinaff_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.oldbait_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.olympic_destroyer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ondritols_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.onhat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.oni_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.onionduke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.onliner_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.op_blockbuster_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.opachki_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.open_carrot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.orangeade_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.orcarat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.orchard_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.orpcbackdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.oski_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.outlook_backdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.overlord_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.owlproxy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.paladin_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pandabanker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pandora_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.parallax_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.parasite_http_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pathloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pathwiper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pay2key_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.payload_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.payloadbin_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pcshare_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pebbledash_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.penco_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.petit_potato_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.petrwrap_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.petya_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pgift_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.phandoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.phantomcore_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.phantomgraph_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.phobos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.phoenix_locker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.phoreal_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.phorpiex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.photofork_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.photolite_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.photoloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pickpocket_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pikabot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pillowmint_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pinchduke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pipcreat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pipemagic_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pipemon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pirpi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pitou_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pittytiger_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pixynet_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pkybot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.plaintee_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.play_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.playwork_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.plead_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ployx_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.plugx_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.plurox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pngdowner_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pocodown_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.poison_ivy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.poison_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.poldat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.polpo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.polyglot_ransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.polyglotduke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.polyvice_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pony_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.poohmilk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.poortry_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.portdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.portstarter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.poscardstealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.poslurp_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.postnaptea_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.poweliks_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.powerduke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.powerloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.powerpool_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.powershellrunner_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.powersniff_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.predator_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.prestige_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.prikormka_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.prilex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.privateloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.project_wood_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.prometei_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.proto8_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.protonbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pseudo_manuscrypt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pslogger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pss_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pteranodon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pterois_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pubload_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pulsartea_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.punkey_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.purelocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.purplefox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.purplewave_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pushdo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.putabmow_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.puzzlemaker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pvzout_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pwndlocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pwnpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.pykspa_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.qaccel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.qadars_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.qakbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.qhost_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.qtbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.quan_pin_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.quantloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.quarterrig_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.quickheal_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.quickmute_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.quirkyloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.quiterat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.r77_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.r980_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.raccoon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.racket_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rad_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.radamant_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.radrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ragnarlocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ragnarok_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.railsetter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ralord_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rambo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ramdo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ramnit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ramsay_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ranbyus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ransoc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ransomexx_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ransomhub_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ransomlock_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rapid_ransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rarog_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rarstar_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ratankba_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ratankbapos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ratel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ravenstealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rawdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rawpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.razr_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rc2fm_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rcs_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rctrl_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rdat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.reactorbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.reaver_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.recordbreaker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.red_gambler_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.redalpha_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.redcurl_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.redleaves_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.redpepper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.redsalt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.redshawl_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.redyms_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.reedbed_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.regin_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.regphantom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.regretlocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rekoobew_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rektloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.remcom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.remcos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.remexi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.remotepe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.remsec_strider_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.remus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.remy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rerdom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.resident_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.retefe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.retro_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.revc2_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.revenant_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.revil_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.revstealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rgdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rhadamanthys_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rhino_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rhttpctrl_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rhysida_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rifdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rikamanu_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rincux_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ripper_atm_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.risepro_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rising_sun_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rm3_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.roadsweep_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rockloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rofin_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rokku_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rokrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.roll_sling_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rombertik_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.romcom_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.romeos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rook_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.roopirs_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.roopy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rorschach_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.roseam_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rover_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rovnix_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.royal_dns_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.royal_ransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.royalcli_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rtm_locker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rtpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ruckguv_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rugmi_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rumish_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.runningrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rustock_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rustonotto_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rusty_claw_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.rustyrocket_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ryuk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ryuk_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sadbridge_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.safenet_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sage_ransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sagerunex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.saigon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.saint_bot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sakula_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.salgorea_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sality_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sanny_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.santa_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sappycache_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sarhust_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sasfis_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.satan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.satana_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.satellite_turla_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sathurbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.scanline_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.scanpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.scarabey_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.scarecrow_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.scavenger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.scieron_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.scoring_math_tea_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.scout_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.scranos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.screencap_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sdbbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.seasalt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.secondhandtea_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sedll_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sedreco_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.seduploader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.selfmake_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sendsafe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sepsys_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sepulcher_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.session_manager_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sfile_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shadow_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shadowhammer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shadowpad_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shady_hammock_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shakti_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shapeshift_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shareip_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sharpknot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shatteredglass_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shifu_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shimrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shipshape_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shortleash_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shrinklocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shujin_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.shylock_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sidetwist_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sidewalk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sidewinder_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sienna_purple_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sierras_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.silence_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.silentgh0st_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.silon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.simda_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.simplefilemover_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sinowal_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sisfader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.skinnyboy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.skip20_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.skipper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.skynet_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.skyplex_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.slave_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.slickshoes_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.slimagent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.slip_screen_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.slothfulmedia_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.slowstepper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.slub_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.smac_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.smanager_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.smarteyes_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.smokeloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.smominru_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.snake_disk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.snappy_client_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.snatch_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.snatchcrypto_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sneepy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.snifula_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.snojan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.snowflake_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sobig_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.socelars_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.socks5_systemz_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.socksbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.socksproxygo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sodamaster_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.solarbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.solaris_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sombrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.soraya_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.soul_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.soundbill_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.soundbite_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spaceship_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spank_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sparrow_door_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spectre_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spedear_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sphijacker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spica_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spider_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.splinter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.splitloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spora_ransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spybot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spyder_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spyder_patchwork_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spyeye_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.spygrace_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.squidloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.squirrelwaffle_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sslmm_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ssload_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stabuniq_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.starcruft_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.starsypound_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.startpage_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.statc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stealbit_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stealc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stealer_0x3401_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stealhook_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stegoloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stilachi_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stinger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stormwind_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stowaway_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stration_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.strelastealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stresspaint_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.strifewater_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.strikesuit_gift_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.strongpity_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.stuxnet_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.subzero_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.suncrypt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sunorcal_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.supernova_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.supper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.suppobox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.svcready_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.swen_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sword_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sykipot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sync_scheduler_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.synccrypt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.synflooder_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sys10_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.syscon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sysget_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sysjoker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.sysraw_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.systembc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.t34loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tabmsgsql_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.taidoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.taintedscribe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.taleret_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tandfuy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tapaoux_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.targetcompany_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tarsip_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.taurus_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tclient_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.telb_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.telebot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.teleport_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.telepowerbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tellyouthepass_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.temp_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tempedreve_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tendyron_dropper_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tenzor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.terminator_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.termite_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.terra_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.teslacrypt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tetra_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tflower_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.thanatos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.thanatos_ransom_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.theme_forest_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.threebyte_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.thumbthief_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.thunderx_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.thunker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tidepool_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tiger_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tigerlite_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tildeb_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tinba_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tiny_turla_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tinyfluff_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tinyloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tinymet_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tinynuke_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tinyturla_ng_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tinytyphon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tiop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tmanger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tofsee_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tokyox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tollbooth_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tonedeaf_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tonerjam_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.topinambour_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tor_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.torisma_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.torrentlocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.touchmove_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.toughprogress_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.transbox_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.transferloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.treasurehunter_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.triback_loader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.trickbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.trochilus_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.troldesh_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.troll_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tropidoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.tuoni_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.turian_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.turla_rpc_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.turla_silentmoon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.turnedup_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.typeframe_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.typehash_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.uacme_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.udpos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ufrstealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.underminer_ek_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_001_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_003_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_006_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_013_korean_malware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_020_cia_vault7_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_023_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_031_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_037_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_039_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_041_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_042_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_044_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_045_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_053_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_061_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_063_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_068_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_069_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_070_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_071_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_073_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_074_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_075_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_076_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_077_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_078_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_080_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_081_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_082_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_087_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_088_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_089_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_090_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_091_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_092_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_094_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_095_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_096_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_098_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_099_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_100_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_101_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_102_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_103_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_104_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_105_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_106_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_107_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_108_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_109_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_110_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_111_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_112_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_113_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_115_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_116_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_118_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_121_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_124_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_125_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.unidentified_126_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.upas_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.upatre_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.urausy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.urlzone_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.usbferry_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.valkyrie_stealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.valley_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vanhelsing_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vapor_rage_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.varenyky_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vawtrak_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.veiledsignal_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.veletrix_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.velso_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vendetta_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.venomloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.venon_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vermilion_strike_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vflooder_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vhd_ransomware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.victorygate_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vidar_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vigilant_cleaner_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.virdetdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.virlock_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.virtualgate_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.virut_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vmzeus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vobfus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vohuk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.void_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.voidoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.voidstealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.voldemort_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.volgmer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vshell_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vsingle_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vskimmer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vx_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.vyveva_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.w32times_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wannacryptor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wannahusky_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.warezov_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.warhawk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.warlock_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.warmcookie_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wastedloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wastedlocker_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.waterminer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.waterspout_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webbytea_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_adspace_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_ausov_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_bolid_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_cson_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_div_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_greencat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_head_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_kt3_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_qbp_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_rave_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_table_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_ugx_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webc2_yahoo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.webmonitor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.whiskerspy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.whispergate_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.whitebird_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.whiteblackcrypt_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.windealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wininetloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.winnti_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.winordll64_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.winos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.winsloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wipbot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wm_rat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wmighost_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wndtest_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wonknu_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.woody_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.woodyrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.woolger_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wormhole_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wpbrutebot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wscspl_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.wslink_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xagent_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xbot_pos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xbtl_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xdspy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xenarmor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xfilesstealer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xfsadm_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xfscashncr_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xiangoop_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xiaoba_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xorist_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xpan_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xpertrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xsplus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xtinyloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xtunnel_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.xxmm_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yahoyah_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yakuza_ransomware_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yanluowang_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yarat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yayih_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yibackdoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ymir_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yoddos_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yokai_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yorekey_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.younglotus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.yty_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zardoor_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zebrocy_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zedhou_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zenar_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zeoticus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zeroaccess_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zerocleare_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zerot_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zeus_action_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zeus_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zeus_mailsniffer_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zeus_openssl_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zeus_sphinx_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zhcat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zitmo_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.ziyangrat_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zloader_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zlob_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zohomurk_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zumanek_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zupdax_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |
| `malpedia/win.zxxz_auto.yar` | Malpedia (Fraunhofer FKIE) | CC BY-SA 4.0 |

## omnia/: Omnia's own rules

| File | Source | Licence |
|---|---|---|
| `omnia/eicar_test_file.yara` | Omnia | Omnia (own rule) |
