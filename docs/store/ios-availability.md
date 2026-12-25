# iPhone and iPad app: which storefronts

Status: proposal for the owner, 25 December 2026. Nothing has been set in App Store Connect. This is not legal advice. It covers the App Store only, not the Mac download.

Related: [submission checklist](ios-submission.md), [export compliance](export-compliance.md).

## The rules that apply

- App Review Guideline [5.4](https://developer.apple.com/app-store/review/guidelines/#vpn-apps): VPN apps use `NEVPNManager`, come from an organisation account, "must not violate local laws", and give the licence in the App Review notes where a territory requires one.
- Guideline [5 (Legal)](https://developer.apple.com/app-store/review/guidelines/#legal): every app must comply with the law of each place where it is offered. A country without any VPN licence can still be a problem.
- WGEX only connects to a server the person sets up. Apple's text does not say whether such a client counts as "offering VPN services". This project treats it as if it does.
- Having no service of its own does not keep a client in a storefront. In 2026 Apple removed clients of that kind from the Russian App Store.

## Countries

"Ask a lawyer" means: leave the storefront out until a lawyer has answered.

| Country | Rule | Source and date | Reaches this app | Proposal |
| --- | --- | --- | --- | --- |
| Russia | Law 149-FZ: access may be restricted under article 15.1, and article 15.8 binds owners of programs that give access to blocked resources. | [Article 15.8](https://www.consultant.ru/document/cons_doc_LAW_61798/1a807328c80a540bd0bb724927d6e774595431dc/) (law as amended 26 June 2026). Removals: [Meduza, 28 March 2026](https://meduza.io/news/2026/03/28/apple-udalila-iz-rossiyskogo-app-store-neskolko-vpn-klientov-i-prilozheniy-dlya-obhoda-blokirovok) (Streisand, V2Box, v2RayTun, Happ), [AdGuard, 28 April 2026](https://adguard-vpn.com/en/blog/trusttunnel-ios-banned-app-store-russia.html) (TrustTunnel; Apple's notice named article 15.1). | Yes in practice. Apple removed clients without a server of their own when the regulator asked. | Exclude |
| Tanzania | "A person shall not render, possess or distribute technology, program, application or any other related thing that allows or helps users to have access to prohibited content." A 2023 notice also required people and companies who cannot do without a VPN, by nature of their work, to declare it with the IP address by 30 October 2023. | [Online Content Regulations 2020](https://www.tcra-ccc.go.tz/uploads/documents/en-1637908806-The%20Electronic%20and%20Postal%20Communications%20(Online%20Content)%20Regulations,%202020.pdf), regulation 16(2); the [2025 amendment](https://www.tcra.go.tz/tovuti/2025/mamlaka-website/documents/regulations/en_1738833320_Online_Content_Amendment_Regulations_2025_GN_No_57_of_28_January_2025_fad57339dc.pdf) changes 16(1) only. [TCRA notice](https://www.tcra.go.tz/tovuti/2023/mamlaka-website/news/attachments/en_1697207356_DECLARATION_OF_USE_OF_VIRTUAL_PRIVATE_NETWORK_VPN_13_10_2023_2_40bbca1822.pdf), 13 October 2023. | Possibly. The ban covers distributing such a program. | Ask a lawyer |
| Myanmar | Establishing a VPN or providing VPN services "within the national cyberspace" needs the ministry's permission. Penalty: prison, fine or both; a fine for a company. | [Cybersecurity Law 1/2025](https://www.moi.gov.mm/moi:eng/news/16633), sections 44 and 70, 1 January 2025 ([translation of those sections](https://www.icnl.org/wp-content/uploads/2025-version-Lincoln.pdf)); in force since [30 July 2025](https://www.allenandgledhill.com/perspectives/articles/31052/mykh-cybersecurity-law-in-force-30-july-2025). | Unclear. The wording is broad, and "establish" is not defined. | Exclude |
| Oman | Encryption in telecommunications needs a licence. Personal use of cryptographic software is not allowed, except SSL. | [Telecommunications Regulatory Act](https://tra.gov.om/pdf/telecom-act-2015-english.pdf), article 48. [Decision 37/2008](https://cyrilla.org/api/files/1589271555692iojnsh37qcd.pdf), article 2, 23 March 2008. No repeal was found. | On paper, yes: the app is cryptographic software. | Ask a lawyer |
| Iran | Circumvention tools are forbidden without a legal permit. | Supreme Council of Cyberspace resolution, clause 6, issued 19 February 2024 ([Mehr News](https://www.mehrnews.com/news/6032749/), 20 February 2024). | No. The App Store has [no Iranian storefront](https://developer.apple.com/help/app-store-connect/reference/app-information/app-store-localizations/). | Nothing to set |
| United Arab Emirates | Misusing an IP address to commit or hide a crime is an offence. VPNs that mainly give access to blocked content are prohibited content. Companies may use VPNs for their own networks. | [Federal Decree-Law 34/2021](https://uaelegislation.gov.ae/en/legislations/1526/download), article 10, in force 2 January 2022. [Regulator's content categories](https://tdra.gov.ae/ar/about/tdra-sectors/information-and-digital-government/departments/policy-and-programs-department/internet-guidelines). [Regulator's statement](https://tdra.gov.ae/en/media/press-release/2016/telecommunications-regulatory-authority-issues-statement-on-the-use-of-vpn-to-cl), 31 July 2016. | No, on this reading: WGEX is not made for reaching blocked content, and use for a crime is the person's act. | Keep |

## One row is held back

One more storefront was assessed, and the proposal for it is to exclude it. Its row is not in this table, because the repository's public-text check refuses the name. Leave that storefront out, and do not choose "all countries", until the owner has decided how to record it.

## Storefronts outside the table

Not assessed. The table covers countries where a restriction was suspected, so it is not a launch list: "Keep" for one country says nothing about any other. Before offering another storefront, check its law for rules on using, distributing or licensing VPN and encryption software, ask a lawyer where that leaves doubt, and add its row here. An owner who offers one without that check takes the risk that Guidelines 5 and 5.4 put on the developer.

India, Singapore, Sri Lanka, Pakistan and Thailand were reported to regulate providers rather than a client for one's own server; that was not checked against their law. Belarus and Turkmenistan were not looked at, and both should be before they are offered.

## When to read this again

Before the first submission, after any removal notice from Apple, and when a storefront is added. An app set to all countries also appears in storefronts that Apple adds later, so [choose the countries by name](https://developer.apple.com/help/app-store-connect/manage-your-apps-availability/manage-availability-for-your-app-on-the-app-store/) and leave the box for future countries unticked.
