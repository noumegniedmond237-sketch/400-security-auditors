import { Severity, VulnerabilityType } from './types';

const vulnerabilityDetails = {
  [VulnerabilityType.HTTP_HEADERS]: {
    title: {
      fr: 'En-têtes de Sécurité HTTP',
      en: 'HTTP Security Headers',
    },
    explanation: {
      fr: "Les en-têtes de sécurité HTTP sont des directives que le serveur envoie au navigateur pour activer des fonctionnalités de sécurité. S'ils sont manquants ou mal configurés, le site peut être exposé à des attaques comme le clickjacking, le cross-site scripting (XSS) et d'autres injections de contenu. Configurer correctement des en-têtes comme Content-Security-Policy (CSP) et X-Frame-Options est une première ligne de défense essentielle.",
      en: 'HTTP Security Headers are directives the server sends to the browser to enable security features. If they are missing or misconfigured, the site can be exposed to attacks like clickjacking, cross-site scripting (XSS), and other content injections. Properly configuring headers like Content-Security-Policy (CSP) and X-Frame-Options is a critical first line of defense.',
    },
  },
  [VulnerabilityType.INSECURE_METHODS]: {
    title: {
      fr: 'Méthodes HTTP Non Sécurisées',
      en: 'Insecure HTTP Methods',
    },
    explanation: {
      fr: "Les serveurs web peuvent être configurés pour autoriser plusieurs méthodes HTTP (GET, POST, PUT, DELETE, etc.). Si des méthodes non nécessaires et potentiellement dangereuses comme PUT ou DELETE sont activées publiquement, un attaquant pourrait les utiliser pour modifier ou supprimer des fichiers sur le serveur. Il est recommandé de n'autoriser que les méthodes strictement nécessaires à l'application.",
      en: "Web servers can be configured to allow various HTTP methods (GET, POST, PUT, DELETE, etc.). If unnecessary and potentially dangerous methods like PUT or DELETE are publicly enabled, an attacker could potentially use them to modify or delete files on the server. It is recommended to only allow methods that are strictly required for the application's functionality.",
    },
  },
  [VulnerabilityType.SENSITIVE_DISCLOSURE]: {
    title: {
      fr: "Divulgation d'Informations Sensibles",
      en: 'Sensitive Information Disclosure',
    },
    explanation: {
      fr: "Cette catégorie couvre les fuites d'informations qui ne sont pas des vulnérabilités directes mais qui peuvent grandement aider un attaquant. Cela inclut des chemins sensibles révélés dans `robots.txt`, des fichiers de sauvegarde (.bak, .env) laissés accessibles, ou des listages de répertoires qui exposent la structure du site. Ces informations peuvent être utilisées pour préparer des attaques plus ciblées.",
      en: "This category covers information leaks that are not direct vulnerabilities but can greatly assist an attacker. This includes sensitive paths revealed in `robots.txt`, backup files (.bak, .env) left accessible, or directory listings that expose the site's structure. This information can be used to prepare more targeted attacks.",
    },
  },
  [VulnerabilityType.TECH_STACK]: {
    title: {
      fr: 'Identification de la Stack Technologique',
      en: 'Technology Stack Identification',
    },
    explanation: {
      fr: "Connaître les technologies utilisées par un site (ex: WordPress 5.1, Apache 2.4) permet à un attaquant de rechercher des vulnérabilités connues (CVEs) pour ces versions spécifiques. Bien que ce ne soit pas une faille en soi, l'utilisation de logiciels obsolètes ou la divulgation de versions précises augmente considérablement la surface d'attaque du site.",
      en: "Knowing the technologies used by a site (e.g., WordPress 5.1, Apache 2.4) allows an attacker to search for known vulnerabilities (CVEs) for those specific versions. While not a flaw in itself, using outdated software or disclosing precise version numbers significantly increases the site's attack surface.",
    },
  },
  [VulnerabilityType.XSS]: {
    title: {
      fr: 'Cross-Site Scripting (XSS)',
      en: 'Cross-Site Scripting (XSS)',
    },
    explanation: {
      fr: "Le Cross-Site Scripting est une vulnérabilité qui permet à un attaquant d'injecter des scripts malveillants (généralement du JavaScript) dans des pages web vues par d'autres utilisateurs. Une attaque XSS réussie peut permettre de voler des informations de session (cookies), de défigurer le site, ou de rediriger l'utilisateur vers un site malveillant. Elle se produit lorsque l'application ne valide pas ou n'échappe pas correctement les données fournies par l'utilisateur avant de les afficher.",
      en: 'Cross-Site Scripting is a vulnerability that allows an attacker to inject malicious scripts (usually JavaScript) into web pages viewed by other users. A successful XSS attack can lead to session cookie theft, website defacement, or redirecting the user to a malicious site. It occurs when an application does not properly validate or escape user-provided data before displaying it.',
    },
  },
  [VulnerabilityType.SQLI]: {
    title: {
      fr: 'Injection SQL (SQLi)',
      en: 'SQL Injection (SQLi)',
    },
    explanation: {
      fr: "L'injection SQL est une technique qui exploite une faille de sécurité dans la couche de base de données d'une application. Elle se produit lorsqu'un attaquant peut manipuler les requêtes SQL envoyées par l'application à sa base de données. Une injection SQL réussie peut permettre de lire, modifier ou supprimer des données sensibles, et dans certains cas, de prendre le contrôle total du serveur de base de données.",
      en: "SQL Injection is a technique that exploits a security vulnerability in an application's database layer. It occurs when an attacker can manipulate the SQL queries sent by the application to its database. A successful SQL injection can read, modify, or delete sensitive data, and in some cases, take full control of the database server.",
    },
  },
  [VulnerabilityType.CLICKJACKING]: {
    title: {
      fr: 'Clickjacking',
      en: 'Clickjacking',
    },
    explanation: {
      fr: "Le clickjacking est une attaque où un utilisateur est trompé pour qu'il clique sur un élément d'une page web qui est invisible ou déguisé en un autre élément. Cela peut l'amener à effectuer des actions à son insu, comme aimer une page, modifier des paramètres de confidentialité ou effectuer un achat. La protection la plus courante contre le clickjacking est l'utilisation de l'en-tête HTTP `X-Frame-Options` ou de la directive `frame-ancestors` de CSP.",
      en: 'Clickjacking is an attack where a user is tricked into clicking on something on a web page that is invisible or disguised as another element. This can cause them to perform actions without their knowledge, such as liking a page, changing privacy settings, or making a purchase. The most common protection against clickjacking is using the `X-Frame-Options` HTTP header or the `frame-ancestors` directive in CSP.',
    },
  },
  [VulnerabilityType.GENERIC]: {
    title: {
      fr: 'Vulnérabilité Générique',
      en: 'Generic Vulnerability',
    },
    explanation: {
      fr: "Cette catégorie s'applique aux observations de sécurité qui ne correspondent pas aux classifications plus spécifiques. Il peut s'agir de mauvaises configurations, de faiblesses logiques ou d'autres problèmes qui pourraient potentiellement être exploités. Il est important d'analyser chaque rapport générique dans son contexte pour comprendre le risque réel.",
      en: 'This category applies to security findings that do not fit into the more specific classifications. This can include misconfigurations, logical weaknesses, or other issues that could potentially be exploited. It is important to analyze each generic report in its context to understand the actual risk.',
    },
  },
};

// FIX: Define a common `Translation` interface to ensure type compatibility between different language objects.
// This resolves TypeScript errors where the inferred types of French and English translations were considered incompatible.
export interface Translation {
  appName: string;
  legalWarningTitle: string;
  legalWarningBody: string;
  targetUrlLabel: string;
  initiateScanButton: string;
  cancelButton: string;
  closeButton: string;
  scanInProgress: string;
  scanReportTitle: string;
  exportJsonButton: string;
  exportMarkdownButton: string;
  exportPdfButton: string;
  noVulnerabilitiesFound: string;
  historyTitle: string;
  historyEmpty: string;
  historyClearAll: string;
  historyDelete: string;
  historyReplay: string;
  historyFindings: string;
  filterTitle: string;
  filterSearchPlaceholder: string;
  filterAllSeverities: string;
  filterAllTypes: string;
  filterActive: string;
  filterReset: string;
  descriptionLabel: string;
  affectedComponentLabel: string;
  recommendationLabel: string;
  errorTitle: string;
  scanCancelledTitle: string;
  scanCancelled: string;
  errorUrlInvalid: string;
  errorApi: string;
  errorApiQuotaTitle: string;
  errorApiQuotaBody: string;
  errorApiKeyTitle: string;
  errorApiKeyBody: string;
  errorApiNetworkTitle: string;
  errorApiNetworkBody: string;
  visualSummaryTitle: string;
  severityDistributionTitle: string;
  vulnerabilityTypeDistributionTitle: string;
  /** Honest disclaimer: the analysis is passive and heuristic. */
  passiveAnalysisNote: string;
  loadingMessages: readonly string[];
  /** Honest, non-dramatic progress labels for the scan. */
  scanSteps: {
    connecting: string;
    checkingHeaders: string;
    readingRobots: string;
    readingSitemap: string;
    probingFiles: string;
    checkingMethods: string;
    enriching: string;
    summarizing: string;
  };
  severities: Record<Severity, string>;
  vulnerabilityDetails: Record<
    VulnerabilityType,
    {
      title: string;
      explanation: string;
    }
  >;
}

export const translations: { fr: Translation; en: Translation } = {
  fr: {
    appName: '400 Security Auditors',
    legalWarningTitle: '[!] AVERTISSEMENT LÉGAL ET ÉTHIQUE :',
    legalWarningBody:
      "Cet outil est conçu à des fins éducatives UNIQUEMENT. Son utilisation sur des sites web sans autorisation explicite et préalable de leurs propriétaires est illégale et contraire à l'éthique. L'utilisateur est seul responsable de ses actions.",
    targetUrlLabel: 'URL CIBLE >',
    initiateScanButton: 'LANCER LE SCAN',
    cancelButton: 'ANNULER',
    closeButton: 'Fermer',
    scanInProgress: '[SCAN EN COURS]',
    scanReportTitle: '> Rapport de Scan',
    exportJsonButton: 'Exporter en JSON',
    exportMarkdownButton: 'Exporter en Markdown',
    exportPdfButton: 'Imprimer / PDF',
    noVulnerabilitiesFound:
      "[SCAN TERMINÉ] : Aucune vulnérabilité significative détectée sur la base de l'analyse passive.",
    historyTitle: '> Historique des Scans',
    historyEmpty: 'Aucun scan précédent.',
    historyClearAll: 'Tout effacer',
    historyDelete: 'Supprimer',
    historyReplay: 'Réafficher',
    historyFindings: 'vulnérabilités',
    filterTitle: '> Filtres',
    filterSearchPlaceholder: 'Rechercher (titre, description, composant)...',
    filterAllSeverities: 'Toutes les sévérités',
    filterAllTypes: 'Tous les types',
    filterActive: 'filtre(s) actif(s)',
    filterReset: 'Réinitialiser',
    descriptionLabel: '[Description] :',
    affectedComponentLabel: '[Composant Affecté] :',
    recommendationLabel: '[Recommandation] :',
    errorTitle: '[ERREUR] :',
    scanCancelledTitle: '[SCAN ANNULÉ] :',
    scanCancelled: "Le scan a été annulé par l'utilisateur.",
    errorUrlInvalid:
      "Le format de l'URL est invalide. Elle doit commencer par http:// ou https://.",
    errorApi:
      "Échec de l'obtention d'une réponse valide de l'auditeur de sécurité IA. La cible est peut-être inaccessible ou l'API rencontre des problèmes.",
    errorApiQuotaTitle: '[QUOTA DÉPASSÉ] :',
    errorApiQuotaBody:
      "Le quota gratuit de l'API Gemini est atteint. Patientez quelques instants avant de relancer un scan, ou activez la facturation sur votre compte Google AI.",
    errorApiKeyTitle: '[CLÉ API INVALIDE] :',
    errorApiKeyBody:
      'La clé API Gemini est invalide, révoquée ou a fuité. Générez une nouvelle clé sur https://aistudio.google.com/app/apikey puis mettez à jour le fichier .env.local.',
    errorApiNetworkTitle: '[ERREUR RÉSEAU] :',
    errorApiNetworkBody:
      'Impossible de joindre le serveur. Vérifiez votre connexion internet ou que la cible est accessible.',
    passiveAnalysisNote:
      "Outil éducatif — l'analyse est passive et heuristique (basée sur l'IA). N'utilisez-le que sur des sites dont vous êtes propriétaire ou avec autorisation explicite.",
    visualSummaryTitle: '> Résumé Visuel',
    severityDistributionTitle: 'Répartition par Sévérité',
    vulnerabilityTypeDistributionTitle: 'Répartition par Type de Vulnérabilité',
    loadingMessages: [
      'Initialisation des relais quantiques...',
      'Contournement de la sécurité du mainframe...',
      'Injection de nœuds de surveillance...',
      'Sondage de la topologie du réseau...',
      'Recherche de ports ouverts...',
      'Analyse des en-têtes HTTP...',
      'Énumération des sous-domaines...',
      'Vérification des traversées de répertoires...',
      "Test des vecteurs d'injection SQL...",
      'Déploiement des sondes de chasse XSS...',
      "Déchiffrement des protocoles de l'ombre...",
      'Compilation du rapport de vulnérabilité...',
    ] as const,
    scanSteps: {
      connecting: 'Connexion à la cible…',
      checkingHeaders: 'Vérification des en-têtes de sécurité HTTP…',
      readingRobots: 'Lecture de robots.txt…',
      readingSitemap: 'Lecture de sitemap.xml…',
      probingFiles: 'Test des fichiers sensibles (.env, .git, sauvegardes)…',
      checkingMethods: 'Vérification des méthodes HTTP autorisées…',
      enriching: 'Enrichissement des résultats par IA…',
      summarizing: 'Génération du résumé exécutif…',
    },
    severities: {
      [Severity.Info]: 'INFO',
      [Severity.Low]: 'FAIBLE',
      [Severity.Medium]: 'MOYEN',
      [Severity.High]: 'ÉLEVÉ',
      [Severity.Critical]: 'CRITIQUE',
    },
    vulnerabilityDetails: {
      [VulnerabilityType.HTTP_HEADERS]: {
        title: vulnerabilityDetails[VulnerabilityType.HTTP_HEADERS].title.fr,
        explanation: vulnerabilityDetails[VulnerabilityType.HTTP_HEADERS].explanation.fr,
      },
      [VulnerabilityType.INSECURE_METHODS]: {
        title: vulnerabilityDetails[VulnerabilityType.INSECURE_METHODS].title.fr,
        explanation: vulnerabilityDetails[VulnerabilityType.INSECURE_METHODS].explanation.fr,
      },
      [VulnerabilityType.SENSITIVE_DISCLOSURE]: {
        title: vulnerabilityDetails[VulnerabilityType.SENSITIVE_DISCLOSURE].title.fr,
        explanation: vulnerabilityDetails[VulnerabilityType.SENSITIVE_DISCLOSURE].explanation.fr,
      },
      [VulnerabilityType.TECH_STACK]: {
        title: vulnerabilityDetails[VulnerabilityType.TECH_STACK].title.fr,
        explanation: vulnerabilityDetails[VulnerabilityType.TECH_STACK].explanation.fr,
      },
      [VulnerabilityType.XSS]: {
        title: vulnerabilityDetails[VulnerabilityType.XSS].title.fr,
        explanation: vulnerabilityDetails[VulnerabilityType.XSS].explanation.fr,
      },
      [VulnerabilityType.SQLI]: {
        title: vulnerabilityDetails[VulnerabilityType.SQLI].title.fr,
        explanation: vulnerabilityDetails[VulnerabilityType.SQLI].explanation.fr,
      },
      [VulnerabilityType.CLICKJACKING]: {
        title: vulnerabilityDetails[VulnerabilityType.CLICKJACKING].title.fr,
        explanation: vulnerabilityDetails[VulnerabilityType.CLICKJACKING].explanation.fr,
      },
      [VulnerabilityType.GENERIC]: {
        title: vulnerabilityDetails[VulnerabilityType.GENERIC].title.fr,
        explanation: vulnerabilityDetails[VulnerabilityType.GENERIC].explanation.fr,
      },
    },
  },
  en: {
    appName: '400 Security Auditors',
    legalWarningTitle: '[!] LEGAL & ETHICAL WARNING:',
    legalWarningBody:
      'This tool is for educational purposes ONLY. Using it on websites without explicit, prior authorization from their owners is illegal and unethical. The user is solely responsible for their actions.',
    targetUrlLabel: 'TARGET URL >',
    initiateScanButton: 'INITIATE SCAN',
    cancelButton: 'CANCEL',
    closeButton: 'Close',
    scanInProgress: '[SCAN IN PROGRESS]',
    scanReportTitle: '> Scan Report',
    exportJsonButton: 'Export JSON',
    exportMarkdownButton: 'Export Markdown',
    exportPdfButton: 'Print / PDF',
    noVulnerabilitiesFound:
      '[SCAN COMPLETE]: No significant vulnerabilities detected based on the passive analysis.',
    historyTitle: '> Scan History',
    historyEmpty: 'No previous scans.',
    historyClearAll: 'Clear all',
    historyDelete: 'Delete',
    historyReplay: 'Replay',
    historyFindings: 'findings',
    filterTitle: '> Filters',
    filterSearchPlaceholder: 'Search (title, description, component)...',
    filterAllSeverities: 'All severities',
    filterAllTypes: 'All types',
    filterActive: 'active filter(s)',
    filterReset: 'Reset',
    descriptionLabel: '[Description]:',
    affectedComponentLabel: '[Affected Component]:',
    recommendationLabel: '[Recommendation]:',
    errorTitle: '[ERROR]:',
    scanCancelledTitle: '[SCAN CANCELLED]:',
    scanCancelled: 'The scan was cancelled by the user.',
    errorUrlInvalid: 'The URL format is invalid. It must start with http:// or https://.',
    errorApi:
      'Failed to get a valid response from the AI security auditor. The target may be inaccessible or the API may be experiencing issues.',
    errorApiQuotaTitle: '[QUOTA EXCEEDED]:',
    errorApiQuotaBody:
      'The free Gemini API quota has been reached. Please wait a few moments before running another scan, or enable billing on your Google AI account.',
    errorApiKeyTitle: '[INVALID API KEY]:',
    errorApiKeyBody:
      'The Gemini API key is invalid, revoked, or has been leaked. Generate a new key at https://aistudio.google.com/app/apikey and update your .env.local file.',
    errorApiNetworkTitle: '[NETWORK ERROR]:',
    errorApiNetworkBody:
      'Unable to reach the server. Check your internet connection or that the target is reachable.',
    passiveAnalysisNote:
      'Educational tool — the analysis is passive and AI-based (heuristic). Only use it on sites you own or are explicitly authorized to test.',
    visualSummaryTitle: '> Visual Summary',
    severityDistributionTitle: 'Severity Distribution',
    vulnerabilityTypeDistributionTitle: 'Vulnerability Type Distribution',
    loadingMessages: [
      'Initializing quantum relays...',
      'Bypassing mainframe security...',
      'Injecting surveillance nodes...',
      'Probing network topology...',
      'Scanning for open ports...',
      'Analyzing HTTP headers...',
      'Enumerating subdomains...',
      'Checking for directory traversal...',
      'Testing for SQL injection vectors...',
      'Deploying XSS hunter probes...',
      'Decrypting shadow protocols...',
      'Compiling vulnerability report...',
    ] as const,
    scanSteps: {
      connecting: 'Connecting to target…',
      checkingHeaders: 'Checking HTTP security headers…',
      readingRobots: 'Reading robots.txt…',
      readingSitemap: 'Reading sitemap.xml…',
      probingFiles: 'Probing sensitive files (.env, .git, backups)…',
      checkingMethods: 'Checking allowed HTTP methods…',
      enriching: 'Enriching findings with AI…',
      summarizing: 'Generating executive summary…',
    },
    severities: {
      [Severity.Info]: 'INFO',
      [Severity.Low]: 'LOW',
      [Severity.Medium]: 'MEDIUM',
      [Severity.High]: 'HIGH',
      [Severity.Critical]: 'CRITICAL',
    },
    vulnerabilityDetails: {
      [VulnerabilityType.HTTP_HEADERS]: {
        title: vulnerabilityDetails[VulnerabilityType.HTTP_HEADERS].title.en,
        explanation: vulnerabilityDetails[VulnerabilityType.HTTP_HEADERS].explanation.en,
      },
      [VulnerabilityType.INSECURE_METHODS]: {
        title: vulnerabilityDetails[VulnerabilityType.INSECURE_METHODS].title.en,
        explanation: vulnerabilityDetails[VulnerabilityType.INSECURE_METHODS].explanation.en,
      },
      [VulnerabilityType.SENSITIVE_DISCLOSURE]: {
        title: vulnerabilityDetails[VulnerabilityType.SENSITIVE_DISCLOSURE].title.en,
        explanation: vulnerabilityDetails[VulnerabilityType.SENSITIVE_DISCLOSURE].explanation.en,
      },
      [VulnerabilityType.TECH_STACK]: {
        title: vulnerabilityDetails[VulnerabilityType.TECH_STACK].title.en,
        explanation: vulnerabilityDetails[VulnerabilityType.TECH_STACK].explanation.en,
      },
      [VulnerabilityType.XSS]: {
        title: vulnerabilityDetails[VulnerabilityType.XSS].title.en,
        explanation: vulnerabilityDetails[VulnerabilityType.XSS].explanation.en,
      },
      [VulnerabilityType.SQLI]: {
        title: vulnerabilityDetails[VulnerabilityType.SQLI].title.en,
        explanation: vulnerabilityDetails[VulnerabilityType.SQLI].explanation.en,
      },
      [VulnerabilityType.CLICKJACKING]: {
        title: vulnerabilityDetails[VulnerabilityType.CLICKJACKING].title.en,
        explanation: vulnerabilityDetails[VulnerabilityType.CLICKJACKING].explanation.en,
      },
      [VulnerabilityType.GENERIC]: {
        title: vulnerabilityDetails[VulnerabilityType.GENERIC].title.en,
        explanation: vulnerabilityDetails[VulnerabilityType.GENERIC].explanation.en,
      },
    },
  },
};
