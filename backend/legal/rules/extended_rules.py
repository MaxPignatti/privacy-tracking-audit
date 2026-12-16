"""Extended ToS / privacy policy clause rules (ads, tracking, enforcement, profiling, etc.)."""

from __future__ import annotations

import re

from legal.rules.engine import Rule
from legal.schema import Severity

FLAGS = re.IGNORECASE


def _r(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, FLAGS)


EXTENDED_RULES: tuple[Rule, ...] = (
    Rule(
        id="e_data_use_for_ads",
        category_id="cat_data_use_for_ads",
        category="data_use_for_ads",
        severity=Severity.MEDIUM,
        base_confidence=0.76,
        label="Data used for advertising",
        rationale="Personal or behavioral data may be used to deliver targeted or personalized ads.",
        positive_patterns=(
            _r(r"targeted\s+(?:advertising|ads|advertisements?)"),  # explicit targeted ads
            _r(r"personalized\s+(?:advertising|ads|advertisements?)"),  # personalized ad delivery
            _r(r"(?:serve|show|display)\s+(?:you\s+)?(?:relevant\s+)?ads"),  # ad serving language
            _r(r"interest(?:s)?[- ]based\s+(?:advertising|ads)"),  # interest-based ads (IBA)
            _r(r"behaviou?ral\s+(?:data|information)[^.]{0,120}(?:ad|advertising|marketing)"),  # behavior linked to ads
            _r(r"(?:location|precise\s+location)[^.]{0,160}(?:ad|advertising|marketing)"),  # location for ads
            _r(r"pubblicit[àa]\s+(?:personalizzat|mirat)"),  # Italian personalized/targeted ads
            _r(r"dati[^.]{0,120}finalit[àa][^.]{0,80}pubblicitar"),  # Italian data for advertising purposes
        ),
        negative_patterns=(
            _r(r"do not use[^.]{0,80}(?:for\s+)?(?:advertising|ads)"),
            _r(r"non utilizziamo[^.]{0,100}pubblicit"),
            _r(r"without\s+(?:using\s+)?(?:it\s+)?for\s+advertising"),
            # Bare navigation link / heading text — no substantive policy claim
            _r(r"^(?:Interest[- ]Based\s+Ads?\s+(?:Notice|Policy)|Read\s+(?:our\s+)?Interest[- ]Based|Learn\s+more\s+about\s+(?:interest[- ]based|ad))$"),
        ),
        exception_patterns=(
            _r(r"opt[- ]?out\s+of\s+(?:interest[- ]based\s+)?ads"),
            _r(r"you\s+may\s+(?:opt\s+out|object|withdraw)"),
        ),
    ),
    Rule(
        id="e_cross_platform_sharing",
        category_id="cat_cross_platform_data_sharing",
        category="cross_platform_data_sharing",
        severity=Severity.MEDIUM,
        base_confidence=0.72,
        label="Cross-product or cross-platform data use",
        rationale="Data may be combined or shared across products, apps, or services of the same company.",
        positive_patterns=(
            _r(r"across\s+(?:our\s+)?(?:products|services|platforms|apps)"),  # data use across offerings
            _r(r"combine[^.]{0,120}(?:information|data)[^.]{0,80}(?:affiliat|services|products)"),  # combined with other units
            _r(r"(?:other|related)\s+(?:services|apps|sites)[^.]{0,120}(?:share|combine|use)"),  # related services linkage
            _r(r"family\s+of\s+(?:companies|apps|services)"),  # corporate family wording
            _r(r"affiliates?\s+and\s+(?:subsidiaries|related\s+entities)"),  # affiliate group sharing
            _r(r"condivid(?:ere|iamo|ono)[^.]{0,120}(?:altre\s+)?(?:app|piattaform|servizi)\s+(?:del\s+)?gruppo"),  # Italian group apps
            _r(r"consolidat[eo][^.]{0,100}(?:profile|account|information)"),  # consolidated profile across properties
            _r(r"sync(?:hroniz)?e[^.]{0,80}(?:data|information|activity)[^.]{0,100}(?:across|between)"),  # sync across surfaces
        ),
        negative_patterns=(
            _r(r"do not\s+(?:combine|link|merge|share)[^.]{0,100}(?:across|between)"),
            _r(r"isolat[ed][^.]{0,80}(?:per\s+)?(?:service|product|app)"),
        ),
        exception_patterns=(
            _r(r"only\s+with\s+(?:your\s+)?(?:explicit\s+)?consent"),
            _r(r"solo\s+con\s+(?:il\s+)?(?:tuo\s+)?consenso"),
        ),
    ),
    Rule(
        id="e_third_party_tracking",
        category_id="cat_third_party_tracking",
        category="third_party_tracking",
        severity=Severity.MEDIUM,
        base_confidence=0.74,
        label="Third-party tracking or collection",
        rationale="Third parties such as partners, SDKs, or pixels may collect or track user data.",
        positive_patterns=(
            _r(r"third[- ]party\s+(?:pixels?|SDKs?|cookies?|tags?)"),  # third-party technical trackers
            _r(r"(?:our\s+)?partners?\s+(?:may\s+)?(?:collect|track|receive)"),  # partners collect/track
            _r(r"(?:ad\s+)?networks?\s+(?:may\s+)?(?:collect|track)"),  # ad networks collection
            _r(r"analytics\s+(?:providers?|vendors?)[^.]{0,80}(?:collect|receive)"),  # analytics vendors
            _r(r"embedded\s+(?:content|scripts?|widgets?)[^.]{0,100}(?:third|partner)"),  # embedded third-party tech
            _r(r"fornitor[ie]\s+di\s+(?:servizi\s+)?(?:pubblicit|analit|tracciamento)"),  # Italian ad/analytics vendors
            _r(r"pixel\s+di\s+(?:terze\s+parti|reti\s+sociali)"),  # Italian social/ad pixels
            _r(r"(?:SDK|software\s+development\s+kit)[^.]{0,120}(?:third|partner|vendor)"),  # third-party SDKs
        ),
        negative_patterns=(
            _r(r"do not\s+(?:allow\s+)?third\s+parties\s+to\s+track"),
            _r(r"nessun\s+tracciamento\s+da\s+parte\s+di\s+terze\s+parti"),
        ),
        exception_patterns=(
            _r(r"strictly\s+necessary"),
            _r(r"esclusivamente\s+necessari"),
        ),
    ),
    Rule(
        id="e_law_enforcement_disclosure",
        category_id="cat_law_enforcement_disclosure",
        category="law_enforcement_disclosure",
        severity=Severity.MEDIUM,
        base_confidence=0.78,
        label="Law enforcement or government disclosure",
        rationale="Information may be disclosed to authorities, courts, or regulators when disclosure verbs apply.",
        positive_patterns=(
            _r(
                # \bwarrant\b (not "warranty"), \bregulators?\b (not "regulatory"),
                # \bcourt\b (not "courtesy"), \bofficials?\b (not "officially")
                r"(?:(?:disclos|shar|releas|transmit|transfer|provid(?:e|ing)?|furnish)\w*|"
                r"respond\s+to|comply\s+with|cooperate\s+with)[^.]{0,220}"
                r"(?:law\s+enforcement|police|government\s+authorit|\bcourt\b|subpoena|\bwarrant\b|"
                r"legal\s+process|\bofficials?\b|\bregulators?\b)"
            ),
            _r(
                r"(?:law\s+enforcement|police|government\s+authorit|\bcourt\b|subpoena|\bwarrant\b|legal\s+process)"
                r"[^.]{0,220}"
                r"(?:(?:disclos|shar|releas|transmit|transfer|provid(?:e|ing)?|furnish)\w*|"
                r"\b(?:information|data|records?)\b)"
            ),
            _r(
                r"(?:(?:disclos|shar|releas|provid(?:e|ing)?)\w*)[^.]{0,200}"
                r"(?:prevent\s+(?:harm|fraud|abuse|illegal)|protect\s+(?:the\s+)?public\s+safety)"
            ),
            _r(
                r"(?:comunichiamo|divulg|trasmettiamo|forniamo)[^.]{0,160}"
                r"(?:forze\s+dell['']?ordine|autorit[àa]\s+(?:giudiziaria|pubblica))"
            ),
            _r(
                r"(?:forze\s+dell['']?ordine|autorit[àa]\s+(?:giudiziaria|pubblica))"
                r"[^.]{0,160}"
                r"(?:comunichiamo|trasmettiamo|divulg|forniscono|comunica)"
            ),
            _r(r"richiest[ae]\s+da\s+(?:legge|autorit)[^.]{0,120}(?:divulg|comunic|fornis)"),
        ),
        negative_patterns=(
            _r(r"will\s+not\s+disclose[^.]{0,120}(?:except\s+as\s+required\s+by\s+law)"),
            _r(r"non\s+divulghiamo[^.]{0,120}(?:salvo\s+obbligo\s+di\s+legge)"),
            # Reject table-of-contents / navigation index text: "Introduction ... Compliance ... regulators"
            _r(r"\bIntroduction\b[^.]{20,400}\bYour\s+privacy\s+(?:controls?|choices|rights)\b"),
            # Section heading concatenation without verb-object structure (ToC bullet list)
            _r(r"(?:Table\s+of\s+Contents?|Privacy\s+Policy\s+Introduction)[^.]{0,500}"
               r"\bCompliance\b"),
        ),
        exception_patterns=(
            _r(r"only\s+(?:in\s+)?response\s+to\s+(?:a\s+)?(?:valid|lawful)"),
            _r(r"solo\s+a\s+seguito\s+di\s+(?:un\s+)?(?:ordine|decisione)\s+giudiziaria"),
        ),
    ),
    Rule(
        id="e_behavioral_profiling",
        category_id="cat_behavioral_profiling",
        category="behavioral_profiling",
        severity=Severity.MEDIUM,
        base_confidence=0.71,
        label="Behavioral profiling or inferred interests",
        rationale="Behavior, usage, or interactions are used to infer interests or build a user profile.",
        positive_patterns=(
            _r(r"infer(?:red|ences?|ring)?[^.]{0,120}(?:interest|preference|characteristic)"),  # inferred attributes
            _r(r"(?:build|create|develop)[^.]{0,80}(?:a\s+)?(?:profile|segments?)"),  # profile building
            _r(r"based\s+on\s+(?:your\s+)?(?:activity|behavior|usage|interactions?)"),  # activity-based logic
            _r(r"(?:personaliz|tailor)[^.]{0,100}(?:experience|content|offer)"),  # personalization from behavior
            _r(r"segment(?:ation|ed)?[^.]{0,80}(?:audience|users?)"),  # audience segmentation
            _r(r"profil(?:o|azione|i)\s+(?:di\s+)?(?:comportamento|navigazione|utente)"),  # Italian behavioral/user profiling
            _r(r"\bprofilazione\b"),
            _r(r"\bprofiling\b"),
            _r(r"creare\s+profili\s+utente"),
            _r(r"profili\s+degli\s+utenti"),
            _r(r"interessi\s+dedotti|deduciamo\s+i\s+tuoi\s+interessi"),  # Italian inferred interests
            _r(r"modell(?:i|azione)\s+(?:comportamentale|predittiv)"),  # behavioral/predictive modeling
            # Recommendation / personalization phrasing used by streaming services (e.g. Spotify Italian ToS)
            _r(r"raccomandazion[ie]\s+(?:musicali?|personalizzat[ae]|basate?\s+su)"),
            _r(r"suggeriment[oi]\s+(?:personalizzat[oi]|basat[oi]\s+su(?:ll[ae]?\s+)?(?:tuo[ie]?\s+)?(?:ascolto|attivit))"),
            _r(r"personalizzazion[ei][^.]{0,80}(?:ascolto|musica|contenut|esperienza|playlist)"),
            _r(r"(?:basato|basata|basati|basate)\s+su[^.]{0,80}(?:cronologia|ascolto|comportamento|interazione)"),
            _r(r"algoritm[oi][^.]{0,100}(?:raccomandazion|suggeriment|personalizzazion|contenut)"),
            # EN equivalents that streaming platforms also use
            _r(r"recommendation[^.]{0,80}(?:algorithm|engine|system)[^.]{0,80}(?:listen|play|watch|usage)"),
            _r(r"personalized\s+(?:recommendations?|playlist|content|experience)[^.]{0,100}"
               r"(?:based\s+on|derived\s+from|using)[^.]{0,80}(?:listen|usage|behavior|activity)"),
            _r(r"(?:listen|play(?:back)?|streaming)\s+(?:history|habits?|data)[^.]{0,100}"
               r"(?:recommend|personaliz|tailor|suggest)"),
        ),
        negative_patterns=(
            _r(r"without\s+creating\s+a\s+profile"),
            _r(r"senza\s+profilazione"),
            _r(r"senza\s+alcun[ae]?\s+finalit[àa]\s+di\s+profilazione"),
            _r(r"nessun[ae]?\s+finalit[àa]\s+di\s+profilazione"),
            _r(r"non\s+si\s+bas[ae]\s+sulla[\s;:,]*profilazione"),
            _r(r"non\s+basat[ae]\s+sulla[\s;:,]*profilazione"),
            _r(r"pubblicit[àa]\s+che\s+non\s+si\s+bas"),
            _r(r"pubblicit[àa][^.]{0,120}non\s+si\s+bas[ae]\s+sulla[\s;:,]*profilazione"),
            _r(r"\blearn\s+more\b"),
            _r(r"\bsee\s+our\s+(?:privacy|cookie)\b"),
            _r(r"\bread\s+our\s+\w+\s+policy\b"),
            _r(r"\brefer\s+to\s+our\b"),
            _r(r"\bvisit\s+our\s+\w+\s+page\b"),
            _r(r"\bfor\s+more\s+information\b"),
            _r(r"\b(?:per\s+)?maggiori\s+informazioni\b"),
            _r(r"\bconsulta\s+(?:la\s+)?(?:nostra\s+)?(?:privacy|informativa)\b"),
            _r(r"\bPrivacy\s+Policy\s+to\s+learn\b"),
            # "create a profile" in signup/registration context (account creation, not behavioral profiling)
            _r(r"(?:sign\s+up|register|signing\s+up)[^.]{0,120}create\s+a\s+profile"),
            _r(r"create\s+a\s+profile[^.]{0,120}(?:email\s+(?:address)?|phone\s+number|your\s+name|date\s+of\s+birth)"),
        ),
        exception_patterns=(
            _r(r"you\s+can\s+(?:object|opt\s+out)"),
            _r(r"diritto\s+di\s+opposizione"),
        ),
    ),
    Rule(
        id="e_data_from_third_parties",
        category_id="cat_data_collected_from_third_parties",
        category="data_collected_from_third_parties",
        severity=Severity.MEDIUM,
        base_confidence=0.73,
        label="Data from third parties or partners",
        rationale="Personal data is obtained from advertisers, partners, data brokers, or other external sources.",
        positive_patterns=(
            _r(r"(?:receive|obtain|collect)[^.]{0,120}(?:from\s+)?(?:third\s+parties|partners|advertisers)"),  # receive from externals
            _r(r"data\s+brokers?"),  # data broker sourcing
            _r(r"(?:publicly\s+)?available\s+sources?"),  # public or available databases
            _r(r"(?:social\s+)?media\s+platforms?[^.]{0,100}(?:information|data)"),  # data from social platforms
            _r(r"(?:credit|reference)\s+bureaus?"),  # credit/reference agencies
            _r(r"otteniamo\s+(?:informazioni|dati)[^.]{0,120}(?:da\s+)?(?:partner|terze\s+parti|inserzionist)"),  # Italian obtain from partners
            _r(r"fonti\s+esterne|fonti\s+di\s+terze\s+parti"),  # Italian external/third-party sources
            _r(r"acquisit[oi]\s+(?:anche\s+)?(?:al\s+)?di\s+fuori\s+del\s+servizio"),  # acquired outside the service
        ),
        negative_patterns=(
            _r(r"solely\s+from\s+information\s+you\s+provide"),
            _r(r"unicamente\s+dai\s+dati\s+che\s+ci\s+fornisci"),
        ),
        exception_patterns=(
            _r(r"only\s+where\s+permitted\s+by\s+law"),
            _r(r"nel\s+rispetto\s+del\s+GDPR"),
        ),
    ),
    Rule(
        id="e_sensitive_data_collection",
        category_id="cat_sensitive_data_collection",
        category="sensitive_data_collection",
        severity=Severity.LOW,
        base_confidence=0.82,
        label="Sensitive or special category data",
        rationale="The document references health, beliefs, or other special categories of personal data.",
        positive_patterns=(
            _r(r"\bhealth\s+(?:information|data|conditions?|records?)"),  # health data
            _r(r"(?:religious|political)\s+(?:beliefs?|views|opinions?)"),  # religion or politics
            _r(r"(?:racial|ethnic)\s+(?:origin|background)"),  # race/ethnicity
            _r(r"sexual\s+orientation"),  # sexual orientation
            _r(r"biometric\s+(?:data|identifiers?)"),  # biometrics (often sensitive)
            _r(r"dat(?:i|o)\s+(?:categor(?:ia|ie)\s+particolare|sensibil)"),  # Italian special/sensitive categories
            _r(r"(?:orientamento\s+sessuale|opinioni\s+politiche|origine\s+razziale)"),  # Italian Art.9-style examples
            _r(r"Article\s*9|Art\.\s*9[^.]{0,40}GDPR"),  # explicit GDPR Art. 9 reference
        ),
        negative_patterns=(
            _r(r"we\s+do\s+not\s+(?:collect|process)[^.]{0,100}(?:health|biometric)"),
            _r(r"non\s+raccogliamo[^.]{0,100}(?:dati\s+)?sensibili"),
        ),
        exception_patterns=(
            _r(r"only\s+with\s+(?:your\s+)?(?:explicit\s+)?consent"),
            _r(r"esplicito\s+consenso"),
            _r(r"(?:promotes?|incites?).{0,60}(?:discrimination|violence|hatred)"),
        ),
    ),
    Rule(
        id="e_broad_license_grant",
        category_id="cat_broad_license_grant",
        category="broad_license_grant",
        severity=Severity.HIGH,
        base_confidence=0.86,
        label="Broad content license to platform",
        rationale="User grants a wide, transferable license over content including commercial use.",
        positive_patterns=(
            _r(r"(?:worldwide|world[- ]wide)[^.]{0,40}(?:license|licence)"),  # worldwide license
            _r(r"royalty[- ]free[^.]{0,80}(?:license|licence)"),  # royalty-free license
            _r(r"(?:sublicensable|sub[- ]?licen[sc]e)"),  # sublicense rights
            _r(r"irrevocable[^.]{0,60}(?:license|licence|grant)"),  # irrevocable grant
            _r(r"perpetual[^.]{0,60}(?:license|licence)"),  # perpetual license
            _r(r"grant\s+(?:us|the\s+(?:company|service))[^.]{0,120}(?:license|licence)"),  # grant us a license
            _r(r"licenza\s+(?:mondiale|perpetua|non\s+esclusiva|gratuita)"),  # Italian broad license terms
            _r(r"ced(?:ere|i)\s+(?:a\s+)?[^.]{0,40}(?:diritti|uso)[^.]{0,80}(?:contenut|materiale)"),  # assign use of content
        ),
        negative_patterns=(
            _r(r"limited\s+license\s+solely\s+to\s+(?:operate|provide)"),
            _r(r"licenza\s+limitata\s+esclusivamente"),
        ),
        exception_patterns=(
            _r(r"you\s+retain\s+ownership"),
            _r(r"rimani\s+titolare\s+dei\s+diritti"),
        ),
    ),
    Rule(
        id="e_account_suspension_no_notice",
        category_id="cat_account_suspension_no_notice",
        category="account_suspension_no_notice",
        severity=Severity.HIGH,
        base_confidence=0.8,
        label="Suspension or termination without notice",
        rationale="Accounts may be suspended or terminated immediately or without prior explanation.",
        positive_patterns=(
            _r(r"(?:suspend|disable|terminate)[^.]{0,120}(?:without\s+(?:prior\s+)?notice|at\s+any\s+time)"),  # suspend without notice
            _r(r"immediately\s+(?:suspend|terminate|disable)"),  # immediate enforcement
            _r(r"(?:for\s+any\s+reason|no\s+reason)[^.]{0,80}(?:terminat|suspend)"),  # any/no reason termination
            _r(r"without\s+(?:liability|obligation)[^.]{0,60}(?:terminat|suspend)"),  # terminate without obligation to explain
            _r(r"at\s+our\s+(?:sole\s+)?discretion[^.]{0,100}(?:terminat|suspend|remov)"),  # discretionary removal
            _r(r"sospend(?:ere|iamo)[^.]{0,80}(?:senza\s+preavviso|immediatamente)"),  # Italian without notice/immediate
            _r(r"interrompere\s+l['']?accesso[^.]{0,60}(?:in\s+qualsiasi\s+momento|senza\s+preavviso)"),  # cut access anytime
            _r(r"rescindere[^.]{0,80}(?:senza\s+obbligo\s+di\s+motivazione)"),  # terminate without motivation
        ),
        negative_patterns=(
            _r(r"(?:reasonable|advance)\s+notice[^.]{0,80}(?:terminat|suspend)"),
            _r(r"previo\s+preavviso[^.]{0,80}(?:sospension|terminaz)"),
            # "with or without notice" is ambiguous about notice — it belongs to
            # ``cat_unilateral_termination`` (broad discretion), not to the
            # "no-notice" category. Without this guard the boilerplate phrase
            # "terminate your account at any time … with or without notice"
            # double-counts as both unilateral_termination and no_notice.
            _r(r"with\s+or\s+without\s+(?:prior\s+)?notice"),
            _r(r"con\s+o\s+senza\s+preavviso"),
        ),
        exception_patterns=(
            _r(r"except\s+where\s+required\s+by\s+law\s+to\s+provide\s+notice"),
            _r(r"salvo\s+obblighi\s+di\s+legge\s+in\s+materia\s+di\s+informazione"),
            _r(r"you\s+(?:can|may|wish\s+to)\b.{0,120}?\bclos(?:e|ing)\b.{0,30}account"),
            _r(r"you\s+(?:can|may|wish\s+to)\s+(?:close|terminate|end|cancel)\b.{0,60}account"),
            _r(r"(?:both|either)\s+(?:you\s+and|party).{0,60}with\s+notice"),
            _r(r"with\s+(?:prior\s+)?notice\s+to\s+the\s+other"),
            _r(r"you\s+can\s+do\s+so\s+by\s+closing\s+your\s+account"),
            _r(r"if\s+you\s+(?:wish|want|choose)\s+to\s+terminate"),
        ),
        exception_suppresses=True,
    ),
    Rule(
        id="e_minors_data",
        category_id="cat_minors_data",
        category="minors_data",
        severity=Severity.LOW,
        base_confidence=0.74,
        label="Children or minors data practices",
        rationale="The policy addresses users under a minimum age, parental consent, or child-directed data.",
        positive_patterns=(
            _r(r"\b(?:children|child|kids?|minors?)\b[^.]{0,120}(?:personal\s+)?(?:data|information)"),  # children + data
            _r(r"under\s+(?:the\s+age\s+of\s+)?(?:13|16|18)\b"),  # common policy age thresholds (COPPA-style)
            _r(r"parental\s+(?:consent|permission|authoriz)"),  # parental consent flows
            _r(r"COPPA|children'?s?\s+online\s+privacy"),  # COPPA or children's privacy
            _r(r"non\s+destinat[oi]\s+ai\s+minori"),  # Italian not directed at minors
            _r(r"consenso\s+dei\s+genitori|tutori"),  # Italian parent/guardian consent
            _r(r"minorenni|fanciull[ei]|ragazz[ei]\s+di\s+et[àa]"),  # Italian minors wording
            _r(r"verific(?:are|hiamo)\s+l['']?et[àa]"),  # age verification
        ),
        negative_patterns=(
            _r(r"not\s+directed\s+at\s+(?:children|anyone\s+under)"),
            _r(r"non\s+raccogliamo\s+consapevolmente\s+dati\s+da\s+bambini"),
        ),
        exception_patterns=(
            _r(r"delete\s+(?:such\s+)?(?:information|data)\s+(?:promptly|upon)"),
            _r(r"cancell(?:are|iamo)\s+(?:i\s+)?dati[^.]{0,80}(?:minorenni|bambini)"),
        ),
    ),
    Rule(
        id="e_contact_data_upload",
        category_id="cat_contact_data_upload",
        category="contact_data_upload",
        severity=Severity.MEDIUM,
        base_confidence=0.77,
        label="Contact list or address book upload",
        rationale="Users may upload contacts, phone numbers, or address-book data relating to third parties.",
        positive_patterns=(
            _r(r"upload\s+(?:your\s+)?(?:contacts?|address\s+book)"),  # explicit upload contacts
            _r(r"(?:import|sync(?:hroniz)?e)\s+(?:your\s+)?(?:contacts?|phonebook)"),  # import/sync contacts
            _r(r"invite\s+(?:your\s+)?(?:friends?|contacts?)"),  # invite flow using contacts
            _r(r"(?:access|permission)\s+to\s+(?:your\s+)?(?:contacts?|address\s+book)"),  # OS contacts permission
            _r(r"phone\s+numbers?\s+(?:of\s+)?(?:your\s+)?(?:friends?|contacts?)"),  # phone numbers of others
            _r(r"(?:\brubrica\b|contatti\s+del\s+telefono|lista\s+contatti)"),  # Italian address book / contact list
            _r(r"caric(?:are|hi)\s+(?:i\s+)?(?:contatti|numeri)"),  # upload contacts/numbers
            _r(r"invitare\s+(?:i\s+)?(?:tuoi\s+)?amici[^.]{0,80}(?:contatti|\brubrica\b)"),  # invite friends via contacts
        ),
        negative_patterns=(
            _r(r"\brubricazione\b"),
            _r(r"we\s+do\s+not\s+(?:access|upload|collect)\s+(?:your\s+)?contacts?"),
            _r(r"non\s+accediamo\s+alla\s+rubrica"),
        ),
        exception_patterns=(
            _r(r"only\s+with\s+(?:your\s+)?(?:explicit\s+)?consent"),
            _r(r"hash(?:ed)?\s+(?:before|prior)\s+to\s+upload"),  # privacy-preserving hashing
        ),
    ),
    Rule(
        id="e_off_platform_tracking",
        category_id="cat_off_platform_tracking",
        category="off_platform_tracking",
        severity=Severity.MEDIUM,
        base_confidence=0.72,
        label="Off-platform or cross-site tracking by the company",
        rationale="The service tracks or receives activity from third-party sites, apps, or embedded features.",
        positive_patterns=(
            _r(r"(?:off[- ]site|off[- ]platform|outside\s+(?:of\s+)?(?:our\s+)?(?:app|site|service))"),  # explicit off-platform scope
            _r(r"(?:other\s+)?websites?\s+and\s+apps?[^.]{0,120}(?:track|collect|receive)"),  # other sites + collection
            _r(r"when\s+you\s+(?:visit|use)[^.]{0,80}(?:third[- ]party|other)\s+(?:sites?|apps?|pages?)"),  # visit third-party with tracking
            _r(r"(?:like|share)\s+button[^.]{0,120}(?:track|collect|information)"),  # social buttons sending data
            _r(r"embedded\s+(?:on|in)[^.]{0,80}(?:third[- ]party|partner)"),  # embedded on partner properties
            _r(r"(?:log\s+in|sign\s+in)\s+with[^.]{0,60}(?:on\s+other|across)"),  # SSO across properties (company-led)
            _r(r"tracciamento\s+al\s+di\s+fuori\s+del\s+sito"),  # Italian off-site tracking
            _r(r"attivit[àa][^.]{0,100}(?:su\s+)?siti\s+web\s+terzi"),  # activity on third-party websites
        ),
        negative_patterns=(
            _r(r"third\s+parties\s+may\s+track[^.]{0,120}(?:we\s+do\s+not)"),
            _r(r"non\s+tracciamo\s+le\s+tue\s+attivit[àa]\s+estern"),
        ),
        exception_patterns=(
            _r(r"you\s+can\s+control[^.]{0,80}(?:cookie|tracking)"),
            _r(r"impostazioni\s+dei\s+cookie"),
        ),
    ),
    # -----------------------------------------------------------------------
    # AI content generation and algorithmic pricing
    # -----------------------------------------------------------------------
    Rule(
        id="e_ai_generated_content",
        category_id="cat_ai_generated_content",
        category="ai_generated_content",
        severity=Severity.MEDIUM,
        base_confidence=0.78,
        label="AI-generated content shown to users",
        rationale=(
            "The service uses AI or generative models to create content, summaries, or responses "
            "presented to users, raising transparency and accountability questions."
        ),
        positive_patterns=(
            _r(r"(?:content|text|image|video|audio|response|output|result)s?"
               r"[^.]{0,80}(?:generated|created|produced|written)[^.]{0,60}"
               r"(?:artificial\s+intelligence|AI|machine\s+learning|generative\s+model)"),
            _r(r"(?:AI|artificial\s+intelligence|machine\s+learning)[^.]{0,80}"
               r"(?:generat|creat|produc|writ)[^.]{0,60}"
               r"(?:content|text|image|response|description|summary)"),
            _r(r"generative\s+(?:AI|artificial\s+intelligence|model)"),
            _r(r"\bLLM\b[^a-zA-Z]"),  # large language model
            _r(r"large\s+language\s+model"),
            _r(r"AI[- ]generated"),
            _r(r"(?:chatbot|virtual\s+assistant|AI\s+assistant)[^.]{0,100}"
               r"(?:may|might|can|could)[^.]{0,60}(?:generate|provide|produce|create)"),
            _r(r"automatically\s+generated\s+(?:content|text|response|summary|description)"),
            # OpenAI-style indirect phrasing: "Output" = content produced by the model/service
            _r(r"\bOutput\b[^.]{0,120}(?:generat|creat|produc)[^.]{0,80}"
               r"(?:model|service|system|AI|platform)"),
            _r(r"(?:model|service|system)[^.]{0,80}(?:generat|creat|produc)[^.]{0,80}\bOutput\b"),
            _r(r"\b(?:model\s+)?[Oo]utput\s+(?:means?|refers?\s+to|is\s+defined\s+as)[^.]{0,120}"
               r"(?:generat|creat|produc|content|text|response)"),
            _r(r"content\s+generated\s+by\s+(?:the\s+)?(?:service|model|system|platform|API)"),
            _r(r"generated\s+by\s+(?:our\s+)?(?:model|service|system|API|AI)"),
            # Italian equivalents
            _r(r"contenut[oi]\s+generat[oi][^.]{0,60}"
               r"(?:dall['']?intelligenza\s+artificiale|con\s+(?:l['']?)?IA|tramite\s+AI|con\s+AI)"),
            _r(r"intelligenza\s+artificiale\s+generativa"),
            _r(r"contenut[oi]\s+generati\s+con\s+intelligenza\s+artificiale"),  # exact Subito wording
            _r(r"rispost[ae]\s+automat(?:iche|icamente)[^.]{0,60}"
               r"(?:intelligenza\s+artificiale|AI|chatbot|assistente)"),
            _r(r"modell[oi]\s+(?:di\s+)?intelligenza\s+artificiale[^.]{0,80}"
               r"(?:generat|produc|creat)[^.]{0,40}(?:contenut|rispost|testo|immagin)"),
        ),
        negative_patterns=(
            _r(r"we\s+do\s+not\s+use\s+(?:AI|artificial\s+intelligence)\s+to\s+generate"),
            _r(r"non\s+utilizziamo\s+l['']?(?:IA|intelligenza\s+artificiale)\s+per\s+generare"),
            _r(r"always\s+(?:written|created|reviewed)\s+by\s+(?:a\s+)?human"),
        ),
        exception_patterns=(
            _r(r"clearly\s+label(?:l?ed|ing)\s+as\s+(?:AI[- ])?generated"),
            _r(r"indicat(?:ed|ing)\s+when\s+content\s+is\s+(?:AI[- ])?generated"),
            _r(r"disclosed\s+(?:as\s+)?(?:AI[- ])?generated"),
            _r(r"chiaramente\s+indicat[oi]\s+come\s+generat[oi]\s+(?:dall['']?IA|con\s+AI)"),
        ),
    ),
    # -----------------------------------------------------------------------
    # Data sale to third parties
    # -----------------------------------------------------------------------
    Rule(
        id="e_data_sale_to_third_parties",
        category_id="cat_data_sale_to_third_parties",
        category="data_sale_to_third_parties",
        severity=Severity.HIGH,
        base_confidence=0.84,
        label="Data sold to third parties",
        rationale=(
            "The document explicitly allows the sale, lease, or trade of personal data to external "
            "parties, which may violate GDPR purpose-limitation principles and triggers opt-out "
            "rights under CCPA/CPRA."
        ),
        positive_patterns=(
            _r(r"sell\s+(?:your\s+)?(?:personal\s+)?(?:information|data|details)"),  # direct EN sale
            _r(r"(?:sale|selling)\s+of\s+(?:personal\s+)?(?:data|information)"),
            _r(r"sell[^.]{0,80}(?:personal\s+)?(?:data|information)[^.]{0,60}(?:third\s+parties|partners|advertisers)"),
            _r(r"(?:rent|lease|trade)\s+(?:your\s+)?(?:personal\s+)?(?:information|data)"),  # rent/lease/trade data
            _r(r"may\s+(?:sell|transfer|disclose)[^.]{0,80}(?:data|information)[^.]{0,60}"
               r"(?:third\s+parties|business\s+partners|advertisers)"),
            _r(r"do\s+not\s+sell[^.]{0,120}opt[- ]?out"),  # CCPA "do not sell" disclosures — signals sale is possible
            _r(r"right\s+to\s+opt[- ]?out\s+of\s+(?:the\s+)?(?:sale|selling)"),  # CCPA opt-out right
            _r(r"vendita\s+(?:dei\s+)?(?:tuoi\s+)?(?:dati\s+personali|informazioni)"),  # Italian data sale
            _r(r"vend(?:ere|iamo|ono)[^.]{0,120}(?:dati|informazioni)[^.]{0,60}"
               r"(?:terze\s+parti|partner|inserzionisti)"),
            _r(r"cedere[^.]{0,80}(?:dati\s+personali|informazioni)[^.]{0,60}(?:corrispettivo|compenso)"),  # transfer for consideration
        ),
        negative_patterns=(
            _r(r"we\s+do\s+not\s+sell\s+(?:your\s+)?(?:personal\s+)?(?:information|data)"),
            _r(r"never\s+sell\s+(?:your\s+)?(?:personal\s+)?(?:information|data)"),
            # Italian "non vendiamo / non venderemo / non vendono X (dati|informazioni) Y"
            # — broadened from the original ``(?:i\s+tuoi\s+)?dati`` so common phrasings
            # such as "non vendiamo i dati personali a terze parti" (no possessive)
            # are correctly recognised as a protective disclosure rather than a sale.
            _r(r"\bnon\s+vend(?:iamo|eremo|ono|ere|erete)\b[^.]{0,80}(?:dati|informazioni)"),
            _r(r"\bnon\s+(?:saranno|sono|verranno)\s+vendut[oaie]\b[^.]{0,80}(?:dati|informazioni)"),
            _r(r"\bnon\s+cediamo\s+(?:a\s+pagamento|per\s+corrispettivo)"),
        ),
        exception_patterns=(
            _r(r"only\s+(?:in\s+connection\s+with|as\s+part\s+of)\s+(?:a\s+)?(?:merger|acquisition|sale\s+of\s+(?:the\s+)?(?:company|business))"),
            _r(r"in\s+caso\s+di\s+(?:fusione|acquisizione|cessione\s+d[ie]l?\s+(?:azienda|business))"),
        ),
    ),
    # -----------------------------------------------------------------------
    # Right to use name or likeness in marketing
    # -----------------------------------------------------------------------
    Rule(
        id="e_name_likeness_rights",
        category_id="cat_name_likeness_rights",
        category="name_likeness_rights",
        severity=Severity.HIGH,
        base_confidence=0.83,
        label="Right to use name or likeness in marketing",
        rationale=(
            "The service claims a right to use the user's name, photo, voice, or other identifying "
            "attributes in advertising or promotional materials without additional consent."
        ),
        positive_patterns=(
            _r(r"(?:use|display|publish|feature)[^.]{0,100}"
               r"(?:your\s+)?(?:name|photo(?:graph)?|image|likeness|voice|appearance)[^.]{0,80}"
               r"(?:marketing|advertis|promot|endors|publicl)"),
            _r(r"(?:name|likeness|image|voice)[^.]{0,80}"
               r"(?:marketing|advertis|commercial|endors|promot)"),
            _r(r"right\s+to\s+use[^.]{0,80}"
               r"(?:your\s+)?(?:name|likeness|photo|image|voice)"),
            _r(r"(?:feature|include)\s+(?:you|your\s+(?:name|photo|image))[^.]{0,80}"
               r"(?:advertis|promot|commercial|marketing)"),
            _r(r"testimonial[^.]{0,80}(?:use|display|publish|without\s+(?:additional\s+)?(?:consent|compensation))"),
            _r(r"used\s+for\s+promotional\s+purposes[^.]{0,80}(?:name|image|photo|likeness)"),
            _r(r"(?:nome|foto(?:grafia)?|immagine|voce|sembianze)[^.]{0,100}"
               r"(?:scopi\s+(?:pubblicitari|promozionali|commerciali)|marketing|pubblicità)"),
            _r(r"utilizzare\s+(?:il\s+tuo\s+)?(?:nome|immagine|foto)[^.]{0,80}"
               r"(?:pubblicità|promozione|marketing)"),
        ),
        negative_patterns=(
            _r(r"we\s+will\s+not\s+use\s+(?:your\s+)?(?:name|likeness|image|photo)\s+(?:for|in)\s+"
               r"(?:any\s+)?(?:advertising|marketing|commercial)"),
            _r(r"non utilizzeremo\s+(?:il\s+tuo\s+)?(?:nome|immagine)[^.]{0,80}"
               r"(?:scopi\s+pubblicitari|marketing)"),
            _r(r"senza\s+(?:il\s+tuo\s+)?previo\s+consenso\s+(?:espresso|scritto)"),
        ),
        exception_patterns=(
            _r(r"with\s+(?:your\s+)?(?:prior\s+)?(?:written\s+)?consent"),
            _r(r"only\s+after\s+(?:you\s+)?(?:explicitly|expressly)\s+(?:agree|consent|opt[- ]?in)"),
            _r(r"con\s+il\s+tuo\s+(?:previo\s+)?(?:consenso|accordo)"),
        ),
    ),
    # -----------------------------------------------------------------------
    # Auto-renewal of paid subscriptions
    # -----------------------------------------------------------------------
    Rule(
        id="e_auto_renewal",
        category_id="cat_auto_renewal",
        category="auto_renewal",
        severity=Severity.MEDIUM,
        base_confidence=0.81,
        label="Auto-renewal of paid subscription",
        rationale=(
            "Paid subscriptions renew automatically unless the user explicitly cancels, which may "
            "result in unexpected charges and is subject to consumer protection rules in many "
            "jurisdictions."
        ),
        positive_patterns=(
            _r(r"(?:automatically|auto(?:matically)?)[^.]{0,60}(?:renew|renewal|renewed|charge|billed)"),  # auto-renew EN
            _r(r"(?:subscription|plan|membership)[^.]{0,80}(?:renew|renewal|rolls?\s+over)[^.]{0,60}"
               r"(?:automatically|unless\s+(?:you\s+)?cancel)"),
            _r(r"(?:renew|renewal)[^.]{0,80}(?:unless\s+(?:you\s+)?cancel|until\s+(?:you\s+)?cancel)"),
            _r(r"(?:charged|billed)[^.]{0,80}(?:recurring|automatically|each\s+(?:month|year|period))"),
            _r(r"recurring\s+(?:charge|fee|billing|payment)"),
            _r(r"cancel\s+(?:at\s+least\s+)?(?:\d+\s+days?\s+)?before[^.]{0,80}"
               r"(?:renewal|next\s+(?:billing|charge|payment))"),
            _r(r"rinnovo\s+automatico"),  # Italian auto-renewal
            _r(r"si\s+rinnova\s+automaticamente"),
            _r(r"(?:abbonamento|piano)[^.]{0,80}rinnov[^.]{0,60}automaticamente"),
            _r(r"addebit(?:o|ato|ata)[^.]{0,80}automaticamente[^.]{0,60}"
               r"(?:rinnovo|periodo|scadenza)"),
            _r(r"disdire[^.]{0,80}(?:prima\s+(?:della\s+)?scadenza|rinnovo|termine)"),  # cancel before renewal
        ),
        negative_patterns=(
            _r(r"does\s+not\s+(?:automatically\s+)?renew"),
            _r(r"(?:no\s+)?auto[- ]?renew"),
            _r(r"non\s+si\s+rinnova\s+automaticamente"),
            _r(r"one[- ]time\s+(?:purchase|payment|charge)"),
        ),
        exception_patterns=(
            _r(r"(?:you\s+(?:will\s+)?(?:be\s+)?(?:receive|get)|we\s+(?:will\s+)?send)[^.]{0,80}"
               r"(?:reminder|notice|notification)[^.]{0,60}(?:before|prior\s+to)\s+(?:the\s+)?renewal"),
            _r(r"riceverai\s+(?:un\s+)?(?:promemoria|avviso|notifica)[^.]{0,60}"
               r"(?:prima\s+(?:del\s+)?rinnovo)"),
        ),
    ),
    Rule(
        id="e_algorithmic_pricing",
        category_id="cat_algorithmic_pricing",
        category="algorithmic_pricing",
        severity=Severity.MEDIUM,
        base_confidence=0.80,
        label="Algorithmic or dynamic pricing",
        rationale=(
            "Prices or fees are set dynamically by an algorithm based on demand, user profile, "
            "or other factors, potentially resulting in personalised or differential pricing."
        ),
        positive_patterns=(
            _r(r"dynamic\s+pric(?:ing|es?)"),  # EN direct
            _r(r"surge\s+pric(?:ing|es?)"),  # surge pricing (Uber-style)
            _r(r"demand[- ]based\s+pric(?:ing|es?)"),
            _r(r"algorithm(?:ic)?\s+pric(?:ing|es?)"),
            _r(r"personaliz(?:ed|ation|ing)\s+(?:pric(?:ing|es?)|offers?|rates?)"),
            _r(r"individualized\s+(?:price|offer|rate)"),
            _r(r"we\s+may\s+offer\s+different\s+prices[^.]{0,80}(?:user|individual|personali)"),
            _r(r"pric(?:es?|ing)\s+(?:may\s+)?(?:vary|change|differ)[^.]{0,120}"
               r"based\s+on[^.]{0,80}(?:demand|usage|behav|profile|locat|history)"),
            # Broader "prices may vary" when the context is user-specific or automated
            _r(r"pric(?:es?|ing)\s+(?:may\s+)?vary\s+(?:by\s+(?:user|location|region|country|market)|"
               r"depending\s+on[^.]{0,60}(?:user|account|locat|device|subscription))"),
            _r(r"(?:price|fee|rate)\s+(?:is\s+)?(?:determined|set|calculated)\s+(?:automatically|by\s+(?:our\s+)?(?:system|algorithm|platform))"),
            _r(r"machine\s+learning[^.]{0,100}(?:pric(?:ing|es?)|offer|rate|fee)"),
            _r(r"real[- ]time\s+pric(?:ing|es?)"),
            _r(r"prezz[oi]\s+(?:dinamici?|personalizzat[oi]|variabil[ei])"),  # Italian dynamic/personalised prices
            _r(r"Dynamic\s+[Pp]ricing"),  # exact Subito ToS capitalisation
            _r(r"prezzo[^.]{0,100}(?:calcola|determin)[^.]{0,60}"
               r"(?:automaticamente|algoritmo|sistema|domanda)"),
            _r(r"prezz[oi][^.]{0,100}variano[^.]{0,80}(?:domanda|fattori|momento|utente)"),
            _r(r"prezz[oi][^.]{0,100}(?:calcolat|determinat|stabili)[^.]{0,60}"
               r"(?:automaticamente|algoritmo|sistema\s+automatico)"),
        ),
        negative_patterns=(
            _r(r"same\s+price\s+for\s+(?:all\s+)?(?:users?|everyone|customers?)"),
            _r(r"prezz[oi]\s+uniform[ie]\s+per\s+tutti"),
            _r(r"fixed\s+price[^.]{0,60}(?:regardless|irrespective)"),
        ),
        exception_patterns=(
            _r(r"you\s+(?:can|may|will)\s+(?:see|view|confirm)\s+the\s+(?:final\s+)?price\s+before"),
            _r(r"prezz[oi]\s+(?:finale?\s+)?(?:visible|visualizzat)[^.]{0,60}prima\s+dell['']?acquisto"),
        ),
    ),
)
