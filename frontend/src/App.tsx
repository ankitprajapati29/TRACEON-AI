import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Check,
  Clock3,
  FileSearch,
  Globe,
  History,
  Info,
  LockKeyhole,
  Menu,
  MessageSquare,
  Moon,
  QrCode,
  ScanLine,
  Shield,
  ShieldCheck,
  Sun,
  UploadCloud,
  Volume2,
  X,
  Zap,
} from "lucide-react";
import "./App.css";

type ScanType = "message" | "url" | "phone" | "file" | "qr" | "call";

const scanOptions = [
  {
    id: "message",
    label: "Message",
    icon: MessageSquare,
    description: "WhatsApp, SMS and suspicious text",
  },
  {
    id: "url",
    label: "Website URL",
    icon: Globe,
    description: "Check suspicious links and domains",
  },
  {
    id: "qr",
    label: "QR code",
    icon: QrCode,
    description: "Inspect QR images and embedded links",
  },
  {
    id: "file",
    label: "File",
    icon: FileSearch,
    description: "Documents, images and APK files",
  },
] as const;

const placeholders: Record<ScanType, string> = {
  message: "Paste a suspicious WhatsApp message, SMS or email here...",
  url: "https://example.com/suspicious-link",
  phone: "+91 XXXXX XXXXX",
  qr: "Upload a QR code image to inspect its contents...",
  file: "Upload a suspicious document, image or APK...",
  call: "Paste a call transcript or upload a recording...",
};

const sectionMotion = {
  initial: { opacity: 0, y: 22 },
  animate: { opacity: 1, y: 0 },
  transition: { duration: 0.45, ease: "easeOut" as const },
};

/* ================================
   BACKEND RESPONSE HELPERS
================================ */

const getRiskAssessment = (result: any) =>
  result?.security_assessment ??
  result?.risk_assessment ??
  result?.assessment ??
  result?.result?.security_assessment ??
  result?.result?.risk_assessment ??
  result?.result?.assessment ??
  result;

const getRiskLevel = (result: any): string => {
  const risk = getRiskAssessment(result);

  return String(
    risk?.risk_level ??
      risk?.level ??
      result?.risk_level ??
      "UNKNOWN"
  )
    .replace(/_/g, " ")
    .toUpperCase();
};

const getRiskScore = (result: any): number | null => {
  const risk = getRiskAssessment(result);

  const score =
    risk?.risk_score ??
    risk?.score ??
    result?.risk_score;

  return typeof score === "number" && Number.isFinite(score)
    ? score
    : null;
};

const getRecommendation = (result: any, scanType?: ScanType): string => {
  const risk = getRiskAssessment(result);
  const riskLevel = String(
    risk?.risk_level ?? result?.risk_level ?? ""
  ).toLowerCase();

  if ((scanType ?? result?.scan_type) !== "url" && riskLevel === "low") {
    return "LOW RISK: No strong fraud indicators were found. Stay cautious with unexpected payment requests, suspicious links and requests for personal information.";
  }

  return (
    risk?.recommendation ??
    risk?.recommended_action ??
    result?.recommendation ??
    result?.result?.recommendation ??
    ((scanType ?? result?.scan_type) === "url"
      ? "Verify the website domain independently. Do not enter credentials or OTPs on suspicious websites."
      : "Verify the message independently before taking any action.")
  );
};

const getReasons = (result: any): string[] => {
  const risk = getRiskAssessment(result);
  const reasons =
    risk?.reasons ??
    result?.reasons ??
    result?.analysis?.reasons;

  if (Array.isArray(reasons)) {
    return reasons.filter(
      (reason: any) =>
        typeof reason === "string" && reason.trim()
    );
  }

  if (typeof reasons === "string" && reasons.trim()) {
    return [reasons];
  }

  return [];
};

const getIndicators = (result: any): string[] => {
  const categoryAnalysis = result?.category_analysis ?? {};
  const urlAnalysis = result?.url_analysis ?? {};

  const directIndicators = [
    ...(Array.isArray(result?.indicators) ? result.indicators : []),
    ...(Array.isArray(categoryAnalysis?.matched_indicators)
      ? categoryAnalysis.matched_indicators : []),
    ...(Array.isArray(urlAnalysis?.matched_indicators)
      ? urlAnalysis.matched_indicators : []),
  ];

  const candidateIndicators = Array.isArray(
    categoryAnalysis?.candidate_categories
  )
    ? categoryAnalysis.candidate_categories.flatMap(
        (category: any) =>
          Array.isArray(category?.matched_indicators)
            ? category.matched_indicators : []
      )
    : [];

  return [...new Set(
    [...directIndicators, ...candidateIndicators]
      .map((item: any) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object") {
          return item.name ?? item.label ?? item.description ?? item.indicator ?? "";
        }
        return "";
      })
      .filter((item: any) => typeof item === "string" && item.trim())
  )];
};
const getRiskTone = (risk: string) => {
  const value = risk.toLowerCase();

  if (
    value.includes("high") ||
    value.includes("critical") ||
    value.includes("danger")
  ) {
    return "high";
  }

  if (
    value.includes("medium") ||
    value.includes("moderate") ||
    value.includes("warning")
  ) {
    return "medium";
  }

  if (
    value.includes("low") ||
    value.includes("safe") ||
    value.includes("clean")
  ) {
    return "low";
  }

  return "neutral";
};

const getAssessmentTitle = (tone: string) => {
  switch (tone) {
    case "high":
      return "Potential threat detected";

    case "medium":
      return "Caution advised";

    case "low":
      return "No major indicators detected";

    default:
      return "Assessment completed";
  }
};

const getAssessmentDescription = (result: any, tone: string, scanType?: ScanType) => {
  const reasons = getReasons(result);

  if (reasons.length > 0) {
    return reasons[0];
  }

  if ((scanType ?? result?.scan_type) === "url") {
    if (tone === "high") {
      return "Multiple suspicious URL indicators were detected. Avoid opening this link.";
    }
    if (tone === "medium") {
      return "Suspicious URL patterns detected. Verify the domain before proceeding.";
    }
    return "No major URL threat indicators detected. This does not guarantee the website is safe.";
  }

  if (tone === "low") {
    return "No significant scam indicators were identified. The message appears low risk based on the available analysis.";
  }

  return "Review the findings and recommendation before deciding whether to trust this content.";
};

/* ================================
   URL RESULT DATA HELPERS
================================ */

const getUrlAnalysis = (result: any) => {
  return (
    result?.url_analysis ??
    result?.analysis ??
    result?.result?.url_analysis ??
    {}
  );
};

const getUrlFindings = (result: any): string[] => {
  const analysis = getUrlAnalysis(result);

  const possibleFindings = [
    ...(Array.isArray(result?.threat_findings)
      ? result.threat_findings
      : []),

    ...(Array.isArray(result?.findings)
      ? result.findings
      : []),

    ...(Array.isArray(analysis?.findings)
      ? analysis.findings
      : []),

    ...(Array.isArray(analysis?.matched_indicators)
      ? analysis.matched_indicators
      : []),
  ];

  const normalized = possibleFindings
    .map((item: any) => {
      if (typeof item === "string") {
        return item.trim();
      }

      if (item && typeof item === "object") {
        return (
          item.description ??
          item.message ??
          item.name ??
          item.label ??
          item.indicator ??
          ""
        );
      }

      return "";
    })
    .filter(
      (item: any) =>
        typeof item === "string" && item.trim()
    );

  return [...new Set(normalized)];
};

const getUrlReasons = (result: any): string[] => {
  const analysis = getUrlAnalysis(result);

  const candidates =
    result?.risk_breakdown ??
    result?.score_breakdown ??
    result?.risk_factors ??
    analysis?.risk_breakdown ??
    analysis?.score_breakdown ??
    analysis?.risk_factors ??
    [];

  if (Array.isArray(candidates)) {
    return candidates
      .map((item: any) => {
        if (typeof item === "string") return item;

        if (item && typeof item === "object") {
          return (
            item.description ??
            item.reason ??
            item.name ??
            item.factor ??
            ""
          );
        }

        return "";
      })
      .filter(
        (item: any) =>
          typeof item === "string" && item.trim()
      );
  }

  return [];
};

const getScannedUrl = (result: any): string => {
  return (
    result?.url ??
    result?.original_url ??
    result?.scanned_url ??
    result?.normalized_url ??
    result?.result?.url ??
    ""
  );
};

const getUrlDomain = (result: any): string => {
  const directDomain =
    result?.domain ??
    result?.domain_age?.domain ??
    result?.result?.domain ??
    result?.result?.domain_age?.domain;

  if (directDomain) return String(directDomain);

  try {
    return new URL(getScannedUrl(result)).hostname;
  } catch {
    return "";
  }
};

const getUrlProtocol = (result: any): string => {
  try {
    return new URL(getScannedUrl(result)).protocol
      .replace(":", "")
      .toUpperCase();
  } catch {
    return "";
  }
};

const getDomainAgeData = (result: any) =>
  result?.domain_age ?? result?.result?.domain_age ?? null;

const getDomainAgeText = (result: any): string =>
  getDomainAgeData(result)?.age_text ?? "";

const getDomainRegistrationDate = (result: any): string => {
  const data = getDomainAgeData(result);
  return data?.registered_on ??
    data?.registration_date ??
    data?.created_date ??
    "";
};

const getDomainAgeDays = (result: any): number | null => {
  const days = getDomainAgeData(result)?.age_days;
  return typeof days === "number" && Number.isFinite(days) ? days : null;
};

const isHttpsUrl = (result: any): boolean | null => {
  const protocol = getUrlProtocol(result);
  return protocol ? protocol === "HTTPS" : null;
};
/* ==========================================
   APP
========================================== */

function App() {
  const [activeType, setActiveType] =
    useState<ScanType>("message");

  const [input, setInput] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [notice, setNotice] = useState("");
  const [dark, setDark] = useState(true);
  const [mobileMenu, setMobileMenu] = useState(false);

  // Backend states
  const [loading, setLoading] = useState(false);
  const [scanResult, setScanResult] = useState<any>(null);
  const [voiceLoading, setVoiceLoading] = useState(false);
  const [voicePlaying, setVoicePlaying] = useState(false);
  const audioRef = useRef<HTMLAudioElement | null>(null);

  // VirusTotal states
  const [virusTotalResult, setVirusTotalResult] = useState<any>(null);
  const [virusTotalLoading, setVirusTotalLoading] = useState(false);
  const [, setVirusTotalAttempts] = useState(0);

const [messageVirusTotalResults, setMessageVirusTotalResults] = useState<any[]>([]);
const [messageVirusTotalUrls, setMessageVirusTotalUrls] = useState<string[]>([]);
const [messageVirusTotalStatus, setMessageVirusTotalStatus] = useState("idle");
const [messageVirusTotalLoading, setMessageVirusTotalLoading] = useState(false);

const messageVirusTotalPollingRef = useRef(false);

  const fileRef = useRef<HTMLInputElement>(null);

  const activeOption = scanOptions.find(
    (item) => item.id === activeType
  )!;

  const isFileMode = ["file", "qr", "call"].includes(activeType);
  const speakAnalysis = async () => {
    if (!scanResult || voiceLoading) return;

    if (audioRef.current && !audioRef.current.paused) {
      audioRef.current.pause();
      audioRef.current.currentTime = 0;
      setVoicePlaying(false);
      return;
    }

    const level = getRiskLevel(scanResult);
    const score = getRiskScore(scanResult);
    const findings = getReasons(scanResult).slice(0, 3);
    const action = getRecommendation(scanResult, activeType);

    const speechText = [
      "Welcome to TRACEON AI.",
      `Your ${activeType} security analysis is complete.`,
      `Risk level: ${level}.`,
      score !== null ? `Risk score: ${score} out of 100.` : "",
      findings.length
        ? `Detected findings: ${findings.join(". ")}.`
        : "No specific reasons were returned.",
      `Recommended action: ${action}`,
      "Thank you for using TRACEON AI."
    ].filter(Boolean).join(" ");

    try {
      setVoiceLoading(true);

      const response = await fetch(
        "https://traceon-ai-api-8byt.onrender.com/api/v1/voice/speak",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: speechText, lang: "en" })
        }
      );

      if (!response.ok) throw new Error("Voice generation failed.");

      const audioBlob = await response.blob();
      const audioUrl = URL.createObjectURL(audioBlob);
      const audio = new Audio(audioUrl);

      audioRef.current = audio;

      const cleanup = () => {
        setVoicePlaying(false);
        URL.revokeObjectURL(audioUrl);
        audioRef.current = null;
      };

      audio.onended = cleanup;
      audio.onerror = cleanup;

      await audio.play();
      setVoicePlaying(true);

    } catch (error) {
      console.error("Voice assistance error:", error);
      setNotice("Unable to generate voice. Please try again.");
    } finally {
      setVoiceLoading(false);
    }
  };

  const selectType = (type: ScanType) => {
    setActiveType(type);
    setInput("");
    setFile(null);
    setNotice("");
    setScanResult(null);
    setVirusTotalResult(null);
    setVirusTotalAttempts(0);
  };

  const acceptFile = (selected?: File) => {
    if (!selected) return;

    const maxSize = selected.name.toLowerCase().endsWith(".apk")
      ? 200 * 1024 * 1024
      : 50 * 1024 * 1024;

    if (selected.size > maxSize) {
      setNotice(
        `File exceeds the ${maxSize / (1024 * 1024)} MB limit.`
      );
      return;
    }

    setFile(selected);
    setNotice("");
    setScanResult(null);
  };

  /* ============================
     TRACEON AI API CONNECTION
  ============================ */

  const runCheck = async () => {
    if (loading) return;

    setNotice("");
    setScanResult(null);
    setVirusTotalResult(null);
    setVirusTotalAttempts(0);

    if (isFileMode && !file && !input.trim()) {
      setNotice(
        "Please upload a file or enter a transcript first."
      );
      return;
    }

    if (!isFileMode && !input.trim()) {
      setNotice("Please enter something to check.");
      return;
    }

    // URL validation
    if (activeType === "url") {
      try {
        const parsed = new URL(input.trim());

        if (!["http:", "https:"].includes(parsed.protocol)) {
          throw new Error("Invalid protocol");
        }
      } catch {
        setNotice("Enter a valid HTTP or HTTPS URL.");
        return;
      }
    }

    // Phone validation
    if (
      activeType === "phone" &&
      input.replace(/\D/g, "").length < 7
    ) {
      setNotice("Please enter a valid phone number.");
      return;
    }

    // APK SCAN VALIDATION
    const isApkScan =
      activeType === "file" &&
      file?.name.toLowerCase().endsWith(".apk");

    if (activeType === "file" && file && !isApkScan) {
      setNotice("Currently, only APK files are supported.");
      return;
    }

    // SUPPORTED SCAN TYPES
    if (
      activeType !== "message" &&
      activeType !== "url" &&
      !isApkScan
    ) {
      setNotice(
        `Backend analysis for ${activeOption.label} is not connected yet.`
      );
      return;
    }

    setLoading(true);

    try {
      let endpoint = "";
      let payload: Record<string, string> = {};

      // MESSAGE SCAN
      if (activeType === "message") {
        endpoint =
          "https://traceon-ai-api-8byt.onrender.com/api/v1/scan/message";

        payload = {
          message: input.trim(),
        };
      }

      // URL SCAN
      else if (activeType === "url") {
        endpoint =
          "https://traceon-ai-api-8byt.onrender.com/api/v1/scan/url";

        payload = {
          url: input.trim(),
        };
      }

      // API REQUEST
      let response: Response;

      if (isApkScan && file) {
        const formData = new FormData();
        formData.append("file", file);

        response = await fetch(
          "https://traceon-ai-api-8byt.onrender.com/api/v1/scan/apk",
          {
            method: "POST",
            body: formData,
          }
        );
      } else {
        response = await fetch(endpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify(payload),
        });
      }

      // RESPONSE
      if (!response.ok) {
        let errorMessage = `Server error (${response.status})`;

        try {
          const errorData = await response.json();

          if (errorData.detail) {
            errorMessage = errorData.detail;
          } else if (errorData.message) {
            errorMessage = errorData.message;
          }
        } catch {
          // Ignore invalid error response
        }

        throw new Error(errorMessage);
      }

      const data = await response.json();

      // VALIDATE RESULT
      console.log("TRACEON RAW API RESPONSE:", data);

      if (data.success === false) {
        throw new Error(
          data.message || data.detail || "Backend analysis failed."
        );
      }

      const resultData = data.result ?? data.data ?? data;

      if (!resultData || typeof resultData !== "object") {
        throw new Error("Invalid response received from TRACEON API.");
      }

      // SAVE RESULT
      setScanResult(resultData);
      setNotice("");

      // VIRUSTOTAL SUBMISSION (URL ONLY)
      if (activeType === "url") {
        void (async () => {
          try {
            const vtResponse = await fetch(
              "https://traceon-ai-api-8byt.onrender.com/api/v1/virustotal/scan",
              {
                method: "POST",
                headers: {
                  "Content-Type": "application/json",
                },
                body: JSON.stringify({
                  url: input.trim(),
                }),
              }
            );

            const vtData = await vtResponse.json();

            if (!vtResponse.ok || vtData.success === false) {
              throw new Error(
                vtData.detail ||
                vtData.message ||
                "VirusTotal submission failed."
              );
            }

            setVirusTotalResult(
              vtData.result ?? vtData.data ?? vtData
            );
          } catch (vtError) {
            console.error("VirusTotal submission error:", vtError);

            setVirusTotalResult({
              success: false,
              provider: "VirusTotal",
              status: "error",
              message:
                vtError instanceof Error
                  ? vtError.message
                  : "VirusTotal is temporarily unavailable.",
            });
          }
        })();
      }
    } catch (error) {
      console.error("TRACEON API Error:", error);

      setNotice(
        error instanceof Error
          ? error.message.includes("Failed to fetch")
            ? "Backend connection failed. Make sure TRACEON API is running on port 8000."
            : error.message
          : "Something went wrong during analysis."
      );
    } finally {
      setLoading(false);
    }
  };

  // MESSAGE SCANNER VIRUSTOTAL POLLING
const checkMessageVirusTotal = async () => {
  if (
    messageVirusTotalPollingRef.current ||
    messageVirusTotalUrls.length === 0 ||
    messageVirusTotalStatus !== "pending" ||
    !scanResult
  ) {
    return;
  }

  messageVirusTotalPollingRef.current = true;
  setMessageVirusTotalLoading(true);

  try {
    const response = await fetch(
      "https://traceon-ai-api-8byt.onrender.com/api/v1/virustotal/message/poll",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          urls: messageVirusTotalUrls,
          traceon_score: scanResult.risk_score ?? 0,
        }),
      }
    );

    const data = await response.json();

    if (!response.ok || data.success === false) {
      throw new Error(
        data.detail ||
        data.message ||
        "Unable to retrieve Message VirusTotal results."
      );
    }

    const results = Array.isArray(data.virustotal?.results)
      ? data.virustotal.results
      : [];

    setMessageVirusTotalResults(results);
    setMessageVirusTotalUrls(
      results
        .map((item: any) => item?.url)
        .filter(
          (url: any): url is string =>
            typeof url === "string" && url.trim().length > 0
        )
    );

    setMessageVirusTotalStatus(
      String(data.status || "unavailable")
    );

    const finalAssessment = data.final_assessment;

    if (
      finalAssessment &&
      typeof finalAssessment.final_risk_score === "number"
    ) {
      const finalScore = finalAssessment.final_risk_score;

      const finalLevel = String(
        finalAssessment.final_risk_level || "UNKNOWN"
      ).toUpperCase();

      const recommendation =
        finalLevel === "CRITICAL"
          ? "Strong evidence of malicious activity detected. Do not open the link or share personal information."
          : finalLevel === "HIGH"
            ? "High-risk indicators identified. Do not open the link or share OTPs, passwords, or financial information."
            : finalLevel === "MEDIUM"
              ? "Suspicious indicators identified. Verify the sender and every link independently before taking action."
              : "No significant threat indicators were identified by the available checks. Still verify the sender before trusting the message.";

      setScanResult((previous: any) => {
        if (!previous) return previous;

        return {
          ...previous,
          risk_score: finalScore,
          risk_level: finalLevel,
          recommendation,

          original_traceon_risk_score:
            finalAssessment.original_traceon_score,

          combined_risk: finalAssessment,

          ...(previous.risk_assessment
            ? {
                risk_assessment: {
                  ...previous.risk_assessment,
                  risk_score: finalScore,
                  score: finalScore,
                  risk_level: finalLevel,
                  level: finalLevel,
                  recommendation,
                },
              }
            : {}),

          ...(previous.assessment
            ? {
                assessment: {
                  ...previous.assessment,
                  risk_score: finalScore,
                  score: finalScore,
                  risk_level: finalLevel,
                  level: finalLevel,
                  recommendation,
                },
              }
            : {}),
        };
      });
    }

  } catch (error) {
    console.error("Message VirusTotal polling error:", error);
    setMessageVirusTotalStatus("unavailable");

  } finally {
    messageVirusTotalPollingRef.current = false;
    setMessageVirusTotalLoading(false);
  }
};

const checkVirusTotal = async () => {
    if (virusTotalLoading || !input.trim()) return;

    setVirusTotalLoading(true);

    try {
      const response = await fetch(
        "https://traceon-ai-api-8byt.onrender.com/api/v1/virustotal/poll",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            url: input.trim(),
            traceon_score: scanResult?.risk_score ?? 0,
          }),
        }
      );

      const data = await response.json();

      const vtMessage = String(
        data.result?.message ?? data.message ?? ""
      );

      if (
        data.result?.status === "pending" &&
        /rate.?limit|daily.?limit|quota|request limit|authentication|permission|unavailable/i.test(vtMessage)
      ) {
        setVirusTotalResult({
          ...(data.result || {}),
          success: false,
          status: "error",
          message: vtMessage,
        });
        return;
      }

      if (!response.ok || data.success === false) {
        throw new Error(
          data.detail ||
          data.message ||
          "Unable to retrieve VirusTotal result."
        );
      }

      const combined = data.combined_risk;

      if (combined && data.result?.status === "completed") {
        const finalScore =
          data.final_risk_score ?? combined.combined_risk_score;

        const finalLevel =
          data.final_risk_level ?? combined.risk_level;

        setScanResult((previous: any) => {
          if (!previous) return previous;

          return {
            ...previous,
            risk_score: finalScore,
            risk_level: finalLevel,

            ...(previous.risk_assessment
              ? {
                  risk_assessment: {
                    ...previous.risk_assessment,
                    risk_score: finalScore,
                    score: finalScore,
                    risk_level: finalLevel,
                    level: finalLevel,
                  },
                }
              : {}),

            ...(previous.assessment
              ? {
                  assessment: {
                    ...previous.assessment,
                    risk_score: finalScore,
                    score: finalScore,
                    risk_level: finalLevel,
                    level: finalLevel,
                  },
                }
              : {}),

            original_traceon_risk_score:
              combined.original_traceon_score,
            combined_risk: combined,
          };
        });
      }

      setVirusTotalResult(
        data.result ?? data.data ?? data
      );
    } catch (error) {
      console.error("VirusTotal polling error:", error);

      setVirusTotalResult((previous: any) => ({
        ...(previous || {}),
        success: false,
        status: "error",
        message:
          error instanceof Error
            ? error.message
            : "VirusTotal polling failed.",
      }));
    } finally {
      setVirusTotalLoading(false);
    }
  };

  // AUTOMATIC VIRUSTOTAL POLLING
  useEffect(() => {
    if (activeType !== "url" || virusTotalResult?.status !== "pending") return;

    void checkVirusTotal();

    const timer = window.setInterval(() => {
      void checkVirusTotal();
    }, 5000);

    return () => window.clearInterval(timer);
  }, [activeType, virusTotalResult?.status]);
  // AUTOMATIC MESSAGE VIRUSTOTAL POLLING
useEffect(() => {
  if (
    activeType !== "message" ||
    messageVirusTotalStatus !== "pending" ||
    messageVirusTotalUrls.length === 0
  ) {
    return;
  }

  void checkMessageVirusTotal();

  const timer = window.setInterval(() => {
    void checkMessageVirusTotal();
  }, 60000);

  return () => window.clearInterval(timer);

}, [
  activeType,
  messageVirusTotalStatus,
  messageVirusTotalUrls.join("|"),
  scanResult?.risk_score,
]);

const resetScanner = () => {
    setInput("");
    setFile(null);
    setNotice("");
    setScanResult(null);
    setVirusTotalResult(null);
    setVirusTotalAttempts(0);

    if (fileRef.current) {
      fileRef.current.value = "";
    }
  };

  const navItems = [
    ["Home", "#home"],
    ["Check a threat", "#scanner"],
    ["Protection tools", "#tools"],
    ["Recent checks", "#history"],
  ];

  const riskLevel = scanResult
    ? getRiskLevel(scanResult)
    : "";

  const riskTone = getRiskTone(riskLevel);

  const riskScore = scanResult
    ? getRiskScore(scanResult)
    : null;

  const reasons = scanResult
    ? getReasons(scanResult)
    : [];

  const recommendation = scanResult
    ? getRecommendation(scanResult, activeType)
    : "";
      return (
    <div className={`traceon min-h-screen ${dark ? "theme-dark" : "theme-light"}`}>
      {/* NAVIGATION */}
      <header className="top-nav sticky top-0 z-50">
        <div className="nav-inner mx-auto flex h-[72px] max-w-[1440px] items-center justify-between px-5 md:px-10">
          <a href="#home" className="logo flex items-center gap-3">
            <span className="logo-mark grid size-10 place-items-center rounded-xl">
              <Shield size={21} />
            </span>

            <span className="logo-copy">
              <strong>
                TRACEON<span> AI</span>
              </strong>
              <small>CYBER PROTECTION</small>
            </span>
          </a>

          <nav className={`nav-links ${mobileMenu ? "nav-open" : ""}`}>
            {navItems.map(([label, href], index) => (
              <a
                key={href}
                href={href}
                className={index === 0 ? "nav-active" : ""}
                onClick={() => setMobileMenu(false)}
              >
                {label}
              </a>
            ))}
          </nav>

          <div className="flex items-center gap-2">
            <button
              className="icon-btn"
              title="Toggle theme"
              onClick={() => setDark(!dark)}
            >
              {dark ? <Sun size={18} /> : <Moon size={18} />}
            </button>

            <button className="profile-btn hidden sm:grid" title="Profile">
              A
            </button>

            <button
              className="icon-btn mobile-menu"
              onClick={() => setMobileMenu(!mobileMenu)}
              aria-label="Toggle navigation"
            >
              {mobileMenu ? <X size={19} /> : <Menu size={19} />}
            </button>
          </div>
        </div>
      </header>

      <main id="home" className="mx-auto max-w-[1440px] px-4 md:px-10">
        {/* HERO */}
        <motion.section
          {...sectionMotion}
          className="hero-section relative mt-7 grid items-center gap-8 overflow-hidden rounded-3xl p-7 md:min-h-[370px] md:grid-cols-[1.2fr_0.8fr] md:px-14 md:py-12"
        >
          <div className="hero-glow" />

          <div className="hero-copy relative z-10">
            <div className="hero-label inline-flex items-center gap-2">
              <span className="live-indicator" />
              DIGITAL SAFETY INTELLIGENCE
            </div>

            <h1 className="mt-6 text-5xl font-bold leading-[1.04] tracking-[-0.055em] md:text-7xl">
              Check before
              <br />
              you <span>trust.</span>
            </h1>

            <p className="mt-5 max-w-lg text-sm leading-7 md:text-base">
              Suspicious message? Unknown link? Untrusted file?
              Check digital threats with one simple platform.
            </p>

            <div className="hero-trust mt-7 flex flex-wrap gap-5">
              <span>
                <LockKeyhole size={15} /> Privacy-focused design
              </span>
              <span>
                <ShieldCheck size={15} /> Explainable results
              </span>
            </div>

            <a href="#scanner" className="hero-cta mt-8 inline-flex items-center gap-2">
              Start a security check <ArrowRight size={17} />
            </a>
          </div>

          <div className="hero-visual hidden md:grid" aria-hidden="true">
            <div className="orbit orbit-one" />
            <div className="orbit orbit-two" />
            <div className="orbit orbit-three" />

            <motion.div
              className="visual-core"
              animate={{ y: [0, -7, 0] }}
              transition={{ duration: 5, repeat: Infinity, ease: "easeInOut" }}
            >
              <ShieldCheck size={57} strokeWidth={1.3} />
            </motion.div>

            <div className="orbit-chip chip-one">
              <Globe size={15} /> URL
            </div>
            <div className="orbit-chip chip-two">
              <MessageSquare size={15} /> SMS
            </div>
            <div className="orbit-chip chip-three">
              <FileSearch size={15} /> FILE
            </div>
            <div className="orbit-chip chip-four">
              <QrCode size={15} /> QR
            </div>
          </div>
        </motion.section>

        {/* SCANNER */}
        <motion.section
          {...sectionMotion}
          className="scanner-section scroll-mt-24"
          id="scanner"
        >
          <div className="section-heading">
            <div>
              <div className="section-kicker">THREAT CHECKER</div>
              <h2>What would you like to check?</h2>
              <p>Select a source and provide the suspicious content.</p>
            </div>

            <div className="scanner-secure">
              <LockKeyhole size={14} />
              Secure input
            </div>
          </div>

          <div className={`scanner-panel ${loading ? "is-scanning" : ""}`}>
            <div className="scan-tabs">
              {scanOptions.map((option) => {
                const Icon = option.icon;
                const selected = activeType === option.id;

                return (
                  <button
                    key={option.id}
                    className={`scan-tab ${selected ? "selected" : ""}`}
                    onClick={() => selectType(option.id)}
                  >
                    <Icon size={17} />
                    <span>{option.label}</span>

                    {selected && (
                      <motion.span
                        layoutId="active-tab"
                        className="tab-indicator"
                      />
                    )}
                  </button>
                );
              })}
            </div>

            <div className="scan-body">
              <div className="scan-input-heading">
                <div>
                  <strong>{activeOption.label} analysis</strong>
                  <span>{activeOption.description}</span>
                </div>

                <span className="input-type-tag">
                  INPUT / {activeType.toUpperCase()}
                </span>
              </div>

              <AnimatePresence mode="wait">
                {isFileMode ? (
                  <motion.div
                    key={activeType}
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -8 }}
                    transition={{ duration: 0.18 }}
                  >
                    <div
                      className={`drop-zone ${dragging ? "drag-active" : ""}`}
                      onDragOver={(event) => {
                        event.preventDefault();
                        setDragging(true);
                      }}
                      onDragLeave={() => setDragging(false)}
                      onDrop={(event) => {
                        event.preventDefault();
                        setDragging(false);
                        acceptFile(event.dataTransfer.files[0]);
                      }}
                      onClick={() => fileRef.current?.click()}
                    >
                      <input
                        ref={fileRef}
                        type="file"
                        hidden
                        onChange={(event) => acceptFile(event.target.files?.[0])}
                        accept={
                          activeType === "qr"
                            ? "image/*"
                            : activeType === "call"
                              ? "audio/*,.txt"
                              : activeType === "file"
                                ? ".apk"
                                : ".pdf,.png,.jpg,.jpeg,.webp,.txt,.apk"
                        }
                      />

                      {file ? (
                        <>
                          <div className="drop-icon success">
                            <Check size={23} />
                          </div>
                          <strong className="max-w-full break-all">{file.name}</strong>
                          <span>
                            {(file.size / (1024 * 1024)).toFixed(2)} MB ? Selected
                          </span>

                          <button
                            className="remove-file"
                            onClick={(event) => {
                              event.stopPropagation();
                              setFile(null);
                              if (fileRef.current) fileRef.current.value = "";
                            }}
                          >
                            <X size={14} /> Remove file
                          </button>
                        </>
                      ) : (
                        <>
                          <div className="drop-icon">
                            <UploadCloud size={25} />
                          </div>
                          <strong>
                            Drop your file here or <span>browse files</span>
                          </strong>
                          <p>
  {activeType === "file"
    ? "Maximum 200 MB. APK files only."
    : activeType === "qr"
      ? "Maximum 50 MB. Image files only."
      : "Maximum 50 MB."}
</p>
                        </>
                      )}
                    </div>

                    {activeType === "call" && (
                      <textarea
                        className="transcript-input mt-4 w-full"
                        value={input}
                        onChange={(event) => {
                          setInput(event.target.value);
                          setNotice("");
                        }}
                        placeholder="Optional: paste a call transcript..."
                        rows={3}
                      />
                    )}
                  </motion.div>
                ) : (
                  <motion.div
                    key={activeType}
                    className="text-entry"
                    initial={{ opacity: 0, y: 8 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -8 }}
                    transition={{ duration: 0.18 }}
                  >
                    <textarea
                      value={input}
                      onChange={(event) => {
                        setInput(event.target.value);
                        setNotice("");
                        setScanResult(null);
                      }}
                      placeholder={placeholders[activeType]}
                      rows={activeType === "message" ? 6 : 3}
                      maxLength={activeType === "message" ? 10000 : 2048}
                    />

                    <div className="entry-footer">
                      <span>{input.length.toLocaleString()} characters</span>
                      <button className="clear-btn" onClick={resetScanner}>
                        Clear input
                      </button>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>

              {/* NOTICE */}
              <AnimatePresence>
                {notice && (
                  <motion.div
                    className="notice-message"
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: "auto" }}
                    exit={{ opacity: 0, height: 0 }}
                  >
                    <AlertTriangle size={16} />
                    <span>{notice}</span>
                  </motion.div>
                )}
              </AnimatePresence>

              {/* SCANNING STATE */}
              <AnimatePresence>
                {loading && (
                  <motion.div
                    className="scan-progress-panel"
                    initial={{ opacity: 0, height: 0 }}
                    animate={{ opacity: 1, height: "auto" }}
                    exit={{ opacity: 0, height: 0 }}
                  >
                    <div className="scan-progress-top">
                      <ScanLine size={17} />
                      <span>
                        {activeType === "url"
                          ? "Analyzing website security"
                          : "Analyzing message patterns"}
                      </span>
                      <span className="scan-progress-status">RUNNING</span>
                    </div>

                    <div className="scan-progress-track">
                      <motion.div
                        className="scan-progress-fill"
                        animate={{ width: ["5%", "72%", "94%", "100%"] }}
                        transition={{ duration: 2.4, ease: "easeInOut" }}
                      />

                      <motion.div
                        className="scan-progress-line"
                        animate={{ x: ["-100%", "400%"] }}
                        transition={{ duration: 1.5, repeat: Infinity, ease: "linear" }}
                      />
                    </div>

                    <p>Inspecting content for suspicious patterns and indicators?</p>
                  </motion.div>
                )}
              </AnimatePresence>

              {/* PROFESSIONAL ANALYSIS RESULT */}
              <AnimatePresence>
                {scanResult && (
                  <motion.div
                    className={`scan-result risk-${riskTone}`}
                    initial={{ opacity: 0, y: 18 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -10 }}
                    transition={{ duration: 0.35 }}
                  >
                    {/* RESULT HEADER */}
                    <div className="result-topline">
                      <div className="result-heading">
                        <div className="result-icon">
                          <ShieldCheck size={20} />
                        </div>

                        <div>
                          <span className="result-eyebrow">SCAN COMPLETED</span>
                          <h3>
                            {activeType === "url"
                              ? "Website security assessment"
                              : "Security assessment"}
                          </h3>
                        </div>
                      </div>

                      <span className={`risk-badge ${riskTone}`}>
                        {riskLevel}
                      </span>
                    </div>

                    {/* URL SCAN RESULT */}
                    {activeType === "url" ? (
                      <div className="url-result-content">

                        {/* VERDICT + SCORE */}
                        <div className="professional-result-grid">
                          <div className="professional-score-card">
                            <span className="result-section-label">
                              {activeType === "url" && virusTotalResult?.status === "pending"
                                ? "TRACEON PRELIMINARY SCORE"
                                : virusTotalResult?.status === "completed"
                                  ? "FINAL RISK SCORE"
                                  : "RISK SCORE"}
                            </span>

                            <div className="professional-score-value">
                              {riskScore !== null ? riskScore : "?"}
                              {riskScore !== null && <small>/100</small>}
                            </div>

                            {riskScore !== null && (
                              <div className="professional-score-track">
                                <motion.div
                                  className={`professional-score-fill ${riskTone}`}
                                  initial={{ width: 0 }}
                                  animate={{
                                    width: `${Math.max(
                                      0,
                                      Math.min(100, riskScore)
                                    )}%`,
                                  }}
                                  transition={{ duration: 0.8 }}
                                />
                              </div>
                            )}

                            <p>Risk score reported by the analysis engine</p>
                          </div>

                          <div className="professional-summary-card">
                            <div className="result-section-label">
                              <Activity size={15} />
                              Security verdict
                            </div>

                            <h4>{getAssessmentTitle(riskTone)}</h4>

                            <p>
                              {getAssessmentDescription(scanResult, riskTone, activeType)}
                            </p>
                          </div>
                        </div>

                        {/* SCANNED URL */}
                        <div className="professional-findings url-scanned-address">
                          <div className="result-section-label">
                            <Globe size={15} />
                            Scanned URL
                          </div>

                          <div className="url-evidence-url">
                            <span className="url-evidence-url-label">
                              Target address
                            </span>

                            <span className="url-evidence-url-value">
                              {getScannedUrl(scanResult) || input}
                            </span>
                          </div>
                        </div>

                        {/* DOMAIN INTELLIGENCE */}
                        <div className="professional-findings url-domain-intelligence">
                          <div className="result-section-label">
                            <Globe size={15} />
                            Domain Intelligence
                          </div>

                          <div className="url-intelligence-grid">
                            <div className="url-intelligence-item">
                              <span className="url-intelligence-label">
                                DOMAIN
                              </span>
                              <strong>
                                {getUrlDomain(scanResult) || "Unavailable"}
                              </strong>
                            </div>

                            <div className="url-intelligence-item">
                              <span className="url-intelligence-label">
                                DOMAIN AGE
                              </span>
                              <strong>
                                {getDomainAgeText(scanResult) ||
                                  (getDomainAgeDays(scanResult) !== null
                                    ? `${getDomainAgeDays(scanResult)} days`
                                    : "Unavailable")}
                              </strong>
                            </div>

                            <div className="url-intelligence-item">
                              <span className="url-intelligence-label">
                                REGISTERED ON
                              </span>
                              <strong>
                                {getDomainRegistrationDate(scanResult) || "Unavailable"}
                              </strong>
                            </div>

                            <div className="url-intelligence-item">
                              <span className="url-intelligence-label">
                                PROTOCOL
                              </span>
                              <strong>
                                {getUrlProtocol(scanResult) || "Unavailable"}
                              </strong>
                            </div>

                            <div className="url-intelligence-item">
                              <span className="url-intelligence-label">
                                HTTPS
                              </span>
                              <strong>
                                {isHttpsUrl(scanResult) === null
                                  ? "Unknown"
                                  : isHttpsUrl(scanResult)
                                    ? "Detected"
                                    : "Not detected"}
                              </strong>
                            </div>
                          </div>
                        </div>

                        {/* THREAT FINDINGS */}
                        {getUrlFindings(scanResult).length > 0 && (
                          <div className="professional-findings">
                            <div className="result-section-label">
                              <AlertTriangle size={15} />
                              Threat Findings
                              <span className="findings-count">
                                {getUrlFindings(scanResult).length}
                              </span>
                            </div>

                            <div className="professional-reasons-list">
                              {getUrlFindings(scanResult).map(
                                (finding, index) => (
                                  <div
                                    className="professional-reason"
                                    key={`${index}-${finding}`}
                                  >
                                    <span className="reason-number">
                                      {String(index + 1).padStart(2, "0")}
                                    </span>
                                    <p>{finding}</p>
                                  </div>
                                )
                              )}
                            </div>
                          </div>
                        )}

                        {/* URL ANALYSIS */}
                        {getIndicators(scanResult).filter((item) => !/redirect inspection reached its configured limit/i.test(String(item))).length > 0 && (
                          <div className="professional-findings">
                            <div className="result-section-label">
                              <ScanLine size={15} />
                              URL Analysis
                              <span className="findings-count">
                                {getIndicators(scanResult).filter((item) => !/redirect inspection reached its configured limit/i.test(String(item))).length}
                              </span>
                            </div>

                            <div className="professional-indicators">
                              {getIndicators(scanResult).filter((item) => !/redirect inspection reached its configured limit/i.test(String(item))).map(
                                (indicator, index) => (
                                  <span
                                    className="professional-indicator"
                                    key={`${index}-${indicator}`}
                                  >
                                    <span className="indicator-dot" />
                                    {indicator}
                                  </span>
                                )
                              )}
                            </div>
                            {virusTotalResult?.status === "completed" && (
                              <div className="professional-indicators">
                                {[
                                  ["Malicious", virusTotalResult.statistics?.malicious],
                                  ["Suspicious", virusTotalResult.statistics?.suspicious],
                                  ["Harmless", virusTotalResult.statistics?.harmless],
                                  ["Undetected", virusTotalResult.statistics?.undetected],
                                  ["Timeout", virusTotalResult.statistics?.timeout],
                                ].map(([label, value]) => (
                                  <span className="professional-indicator" key={`vt-${label}`}>
                                    <span className="indicator-dot" />
                                    VirusTotal  {label}: {value ?? 0}
                                  </span>
                                ))}
                              </div>
                            )}
                          </div>
                        )}

                        {/* VIRUSTOTAL INTELLIGENCE */}
                        {activeType === "url" && virusTotalResult && !(virusTotalResult.status === "error" && /submission failed/i.test(String(virusTotalResult.message || ""))) && (
                          <div className="professional-findings">
                            <div className="result-section-label">
                              <ShieldCheck size={15} />
                              VirusTotal Intelligence
                              <span
                                className="findings-count"
                                style={{
                                  color: virusTotalResult.status === "completed"
                                    ? "#22c55e"
                                    : virusTotalResult.status === "pending"
                                      ? "#3b82f6"
                                      : "#f59e0b"
                                }}
                              >
                                {virusTotalResult.status === "completed"
                                  ? "COMPLETED"
                                  : virusTotalResult.status === "pending"
                                    ? "ANALYZING"
                                    : "UNAVAILABLE"}
                              </span>
                            </div>

                            <p className="professional-empty">
                              Independent threat intelligence from VirusTotal.
                              VirusTotal detections are evaluated alongside TRACEON AI findings to calculate the combined risk score.
                            </p>

                            {virusTotalResult.status === "pending" && (
                              <p className="professional-empty">
                                VirusTotal is analyzing this URL. Automatic status checks start immediately.
                              </p>
                            )}

                            {virusTotalResult.status === "error" && !/rate limit reached/i.test(String(virusTotalResult.message || virusTotalResult.error || "")) && (
                              <p className="professional-empty">
                                {virusTotalResult.message ||
                                  virusTotalResult.error ||
                                  "VirusTotal result is currently unavailable."}
                              </p>
                            )}
                          </div>
                        )}

                        {/* RISK BREAKDOWN */}
                        {getUrlReasons(scanResult).length > 0 && (
                          <div className="professional-findings">
                            <div className="result-section-label">
                              <Activity size={15} />
                              Risk Breakdown
                            </div>

                            <div className="professional-reasons-list">
                              {getUrlReasons(scanResult).map(
                                (reason, index) => (
                                  <div
                                    className="professional-reason"
                                    key={`${index}-${reason}`}
                                  >
                                    <span className="reason-number">
                                      {String(index + 1).padStart(2, "0")}
                                    </span>
                                    <p>{reason}</p>
                                  </div>
                                )
                              )}
                            </div>
                          </div>
                        )}

                        {/* MESSAGE VIRUSTOTAL INTELLIGENCE */}
                        {messageVirusTotalStatus !== "idle" && (
                          <div className="professional-findings">
                            <div className="result-section-label">
                              <ShieldCheck size={15} />
                              VirusTotal URL Intelligence
                              <span className="findings-count">
                                {messageVirusTotalStatus === "completed"
                                  ? "COMPLETED"
                                  : messageVirusTotalStatus === "pending"
                                    ? "ANALYZING"
                                    : messageVirusTotalStatus === "not_applicable"
                                      ? "NO URL"
                                      : "UNAVAILABLE"}
                              </span>
                            </div>

                            {messageVirusTotalStatus === "not_applicable" ? (
                              <p className="professional-empty">
                                No URL was found in this message. TRACEON message analysis is used independently.
                              </p>
                            ) : messageVirusTotalResults.length > 0 ? (
                              <div className="professional-reasons-list">
                                {messageVirusTotalResults.map((item: any, index: number) => {
                                  const stats = item?.result?.statistics ?? {};

                                  return (
                                    <div className="professional-reason" key={`${item.url}-${index}`}>
                                      <span className="reason-number">
                                        {String(index + 1).padStart(2, "0")}
                                      </span>

                                      <div className="min-w-0">
                                        <p className="break-all">{item.url}</p>

                                        <p className="professional-empty">
                                          Status: {String(item.status || "unknown").toUpperCase()}
                                          {item.status === "completed"
                                            ? ` Ã‚Â· Malicious: ${stats.malicious ?? 0} Ã‚Â· Suspicious: ${stats.suspicious ?? 0} Ã‚Â· Harmless: ${stats.harmless ?? 0} Ã‚Â· Undetected: ${stats.undetected ?? 0}`
                                            : item.error || item.result?.message
                                              ? ` Ã‚Â· ${item.error || item.result.message}`
                                              : ""}
                                        </p>
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                            ) : (
                              <p className="professional-empty">
                                {messageVirusTotalStatus === "pending"
                                  ? "VirusTotal URL analysis is pending. Results will be checked automatically."
                                  : "VirusTotal URL intelligence is unavailable. The TRACEON assessment remains available."}
                              </p>
                            )}

                            {messageVirusTotalLoading && (
                              <p className="professional-empty">
                                Checking VirusTotal analysis status...
                              </p>
                            )}
                          </div>
                        )}
                        {/* RECOMMENDATION */}
                        <div className={`professional-recommendation ${riskTone}`}>
                          <div className="recommendation-title">
                            <ShieldCheck size={17} />
                            Recommended action
                          </div>

                          <p>{recommendation}</p>
                        </div>

                        {/* DISCLAIMER */}
                        <div className="result-disclaimer">
                          <Info size={14} />
                          Automated URL assessment. HTTPS alone does not guarantee
                          that a website is legitimate or safe.
                        </div>
                      </div>
                    ) : activeType === "file" && scanResult?.analysis_type === "apk_static_analysis" ? (
                      /* APK SECURITY RESULT DASHBOARD */
                      <>
                        {(() => {
                          const apk = scanResult;
                          const metadata = apk.application_metadata ?? {};
                          const assessment = apk.security_assessment ?? {};
                          const permissions = apk.permission_analysis ?? {};
                          const manifest = apk.manifest_analysis ?? {};
                          const dex = apk.dex_analysis ?? {};
                          const fileInfo = apk.file_information ?? {};
                          const fingerprint = apk.file_fingerprint ?? {};
                          const breakdown = assessment.score_breakdown ?? {};
                          const findings = Array.isArray(apk.findings) ? apk.findings : [];
                          const components = Array.isArray(manifest.components) ? manifest.components : [];
                          const permissionList = Array.isArray(metadata.permissions) ? metadata.permissions : [];
                          const warnings = Array.isArray(apk.warnings) ? apk.warnings : [];
                          const dexUrls = Array.isArray(dex.extracted_urls) ? dex.extracted_urls : [];
                          const scannedDex = Array.isArray(dex.scanned_dex_files) ? dex.scanned_dex_files : [];
                          const skippedDex = Array.isArray(dex.skipped_dex_files) ? dex.skipped_dex_files : [];

                          return (
                            <div className="url-result-content">

                              {/* VERDICT + SCORE */}
                              <div className="professional-result-grid">
                                <div className="professional-score-card">
                                  <span className="result-section-label">APK RISK SCORE</span>
                                  <div className="professional-score-value">
                                    {assessment.risk_score ?? "?"}
                                    {assessment.risk_score !== undefined && <small>/100</small>}
                                  </div>
                                  {typeof assessment.risk_score === "number" && (
                                    <div className="professional-score-track">
                                      <motion.div
                                        className={`professional-score-fill ${riskTone}`}
                                        initial={{ width: 0 }}
                                        animate={{ width: `${Math.max(0, Math.min(100, assessment.risk_score))}%` }}
                                        transition={{ duration: 0.8 }}
                                      />
                                    </div>
                                  )}
                                  <p>Heuristic score from static APK analysis</p>
                                </div>

                                <div className="professional-summary-card">
                                  <div className="result-section-label">
                                    <ShieldCheck size={15} />
                                    Security verdict
                                  </div>
                                  <h4>{assessment.risk_level ?? "UNKNOWN"}</h4>
                                  <p>{assessment.verdict ?? "Assessment verdict unavailable."}</p>
                                  <span className={`risk-badge ${riskTone}`}>
                                    {assessment.risk_level ?? "UNKNOWN"}
                                  </span>
                                </div>
                              </div>

                              <div className="apk-view-grid"><details name="apk-view" className="professional-findings apk-view-card mt-4">
                                <summary className="result-section-label" style={{ cursor: "pointer" }}>
                                  <ShieldCheck size={15} />
                                  Simple View â€” Understand This App
                                </summary>
                              {/* APK INFORMATION */}
                              <div className="professional-findings">
                                <div className="result-section-label">
                                  <FileSearch size={15} />
                                  APK Information
                                </div>

                                <div className="url-intelligence-grid">
                                  {[
                                    ["APP NAME", metadata.app_name],
                                    ["PACKAGE NAME", metadata.package_name],
                                    ["VERSION", metadata.version_name],
                                    ["VERSION CODE", metadata.version_code],
                                    ["MIN SDK", metadata.min_sdk_version],
                                    ["TARGET SDK", metadata.target_sdk_version],
                                    ["FILE NAME", fileInfo.filename],
                                    ["FILE SIZE", fileInfo.file_size_mb != null ? `${fileInfo.file_size_mb} MB` : null],
                                    ["PERMISSIONS", metadata.permission_count],
                                    ["ACTIVITIES", metadata.activity_count],
                                    ["SERVICES", metadata.service_count],
                                    ["RECEIVERS", metadata.receiver_count],
                                  ].map(([label, value]) => (
                                    <div className="url-intelligence-item" key={String(label)}>
                                      <span className="url-intelligence-label">{label}</span>
                                      <strong className="break-all">{value ?? "Unavailable"}</strong>
                                    </div>
                                  ))}
                                </div>

                                <div className="professional-reasons-list">
                                  <span className="url-intelligence-label">SHA-256 FINGERPRINT</span>
                                  <p className="break-all">{fingerprint.hash ?? "Unavailable"}</p>
                                </div>
                              </div>

                              {/* SIMPLE VIEW */}
                              <div className="professional-findings mt-4">
                                <div className="result-section-label">
                                  <ShieldCheck size={15} />
                                  Understand This App
                                </div>
                                <p className="professional-empty">
                                  This summary explains only permissions and indicators detected in this APK scan.
                                </p>

                                <div className="professional-result-grid">
                                  <div className="professional-summary-card">
                                    <strong>What can this app access?</strong>
                                    <p>{permissionList.length} permissions are declared. This does not prove actual usage.</p>
                                  </div>
                                  <div className="professional-summary-card">
                                    <strong>Detected security indicators</strong>
                                    <p>{findings.length} indicators were reported by static analysis. They are not confirmed malicious actions.</p>
                                  </div>
                                </div>

                                <div className="professional-reasons-list">
                                  <span className="url-intelligence-label">PERMISSIONS EXPLAINED</span>
                                  {permissionList.length > 0 ? permissionList.map((permission: string, index: number) => {
                                    const explanations: Record<string, string> = {
                                      "android.permission.INTERNET": "Allows internet access for online features and network communication.",
                                      "android.permission.WAKE_LOCK": "Allows the app to keep the device awake during certain operations.",
                                      "android.permission.ACCESS_NETWORK_STATE": "Allows checking network connectivity status.",
                                      "android.permission.RECEIVE_BOOT_COMPLETED": "Allows receiving a broadcast after device startup.",
                                      "com.google.android.gms.permission.AD_ID": "Relates to advertising ID access for advertising and measurement.",
                                      "android.permission.FOREGROUND_SERVICE": "Allows eligible foreground services with system notification requirements.",
                                      "android.permission.READ_EXTERNAL_STORAGE": "Can allow reading shared storage, subject to Android version and restrictions.",
                                      "android.permission.WRITE_EXTERNAL_STORAGE": "Can allow writing shared storage on supported Android versions."
                                    };
                                    return (
                                      <div className="professional-reason" key={`${permission}-${index}`}>
                                        <span className="reason-number">{String(index + 1).padStart(2, "0")}</span>
                                        <div className="min-w-0">
                                          <strong className="break-all">{permission}</strong>
                                          <p>{explanations[permission] ?? "Declared permission; purpose not explained by the current scanner."}</p>
                                          <p>Declared â€” actual usage not verified.</p>
                                        </div>
                                      </div>
                                    );
                                  }) : <p className="professional-empty">No permissions extracted.</p>}
                                </div>

                                <div className="professional-reasons-list">
                                  <span className="url-intelligence-label">DETECTED INDICATORS</span>
                                  {findings.length > 0 ? findings.map((item: any, index: number) => (
                                    <div className="professional-reason" key={`${item.id ?? "finding"}-${index}`}>
                                      <span className="reason-number">{String(index + 1).padStart(2, "0")}</span>
                                      <div className="min-w-0">
                                        <strong className="break-all">{String(item.id ?? item.type ?? "Security indicator").replace(/_/g, " ")}</strong>
                                        <p>{item.description ?? "No description available."}</p>
                                        <p>Severity: {item.severity ?? "UNKNOWN"} Â· Static indicator; actual behavior not verified.</p>
                                      </div>
                                    </div>
                                  )) : <p className="professional-empty">No configured indicators detected.</p>}
                                </div>

                                {Number(manifest.boot_receiver_count ?? 0) > 0 && (
                                  <div className="professional-summary-card">
                                    <strong>Background activity reference</strong>
                                    <p>{manifest.boot_receiver_count} boot receiver(s) detected. Actual background execution was not verified.</p>
                                  </div>
                                )}

                                <div className={`professional-recommendation ${riskTone}`}>
                                  <div className="recommendation-title">
                                    <ShieldCheck size={17} />
                                    What should you do?
                                  </div>
                                  <p>
                                    {assessment.risk_level === "HIGH"
                                      ? "Avoid installing until detected indicators have been reviewed."
                                      : assessment.risk_level === "MEDIUM"
                                        ? "Review permissions and indicators. Install only if you trust the source."
                                        : "No strong configured indicators were detected. This static scan cannot guarantee safety."}
                                  </p>
                                </div>
                              </div>

                              </details>
                              <details name="apk-view" className="professional-findings apk-view-card mt-4">
                                <summary className="result-section-label" style={{ cursor: "pointer" }}>
                                  <FileSearch size={15} />
                                  Technical View â€” Complete Scan Evidence
                                </summary>
                                <p className="professional-empty">
                                  Detailed technical scan results and evidence.
                                </p>{/* SECURITY FINDINGS */}
                              <div className="professional-findings">
                                <div className="result-section-label">
                                  <AlertTriangle size={15} />
                                  Security Findings
                                  <span className="findings-count">{findings.length}</span>
                                </div>

                                {findings.length > 0 ? (
                                  <div className="professional-reasons-list">
                                    {findings.map((item: any, index: number) => (
                                      <div className="professional-reason" key={`${item.id ?? "finding"}-${index}`}>
                                        <span className="reason-number">
                                          {String(index + 1).padStart(2, "0")}
                                        </span>
                                        <div className="min-w-0">
                                          <strong className="break-all">{item.id ?? item.type ?? "Security indicator"}</strong>
                                          <p>{item.description ?? "No description available."}</p>
                                          <p className="break-all">
                                            Severity: {item.severity ?? "UNKNOWN"} Ã‚Â· Score: {item.score ?? 0}
                                          </p>
                                          {item.evidence != null && (
                                            <p className="break-all">
                                              Evidence: {typeof item.evidence === "string"
                                                ? item.evidence
                                                : JSON.stringify(item.evidence)}
                                            </p>
                                          )}
                                        </div>
                                      </div>
                                    ))}
                                  </div>
                                ) : (
                                  <p className="professional-empty">
                                    No configured security indicators were detected.
                                  </p>
                                )}
                              </div>

                              {/* PERMISSION ANALYSIS */}
                              <div className="professional-findings">
                                <div className="result-section-label">
                                  <LockKeyhole size={15} />
                                  Permission Analysis
                                </div>

                                <div className="url-intelligence-grid">
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">TOTAL PERMISSIONS</span>
                                    <strong>{permissions.permission_count ?? permissionList.length}</strong>
                                  </div>
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">HIGH RISK</span>
                                    <strong>{permissions.high_risk_permissions?.length ?? 0}</strong>
                                  </div>
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">MEDIUM RISK</span>
                                    <strong>{permissions.medium_risk_permissions?.length ?? 0}</strong>
                                  </div>
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">LOW RISK</span>
                                    <strong>{permissions.low_risk_permissions?.length ?? 0}</strong>
                                  </div>
                                </div>

                                <div className="professional-reasons-list">
                                  <span className="url-intelligence-label">DECLARED PERMISSIONS</span>
                                  {permissionList.length > 0 ? permissionList.map((permission: string, index: number) => (
                                    <div className="professional-reason" key={`${permission}-${index}`}>
                                      <span className="reason-number">{String(index + 1).padStart(2, "0")}</span>
                                      <p className="break-all">{permission}</p>
                                    </div>
                                  )) : (
                                    <p className="professional-empty">No permissions extracted.</p>
                                  )}
                                </div>

                                {Array.isArray(permissions.unknown_permissions) && permissions.unknown_permissions.length > 0 && (
                                  <p className="professional-empty">
                                    Unknown permissions: {permissions.unknown_permissions.join(", ")}
                                  </p>
                                )}

                                <p className="professional-empty">
                                  {permissions.note ?? "Permission presence indicates capability, not proof of abuse."}
                                </p>
                              </div>

                              {/* MANIFEST ANALYSIS */}
                              <div className="professional-findings">
                                <div className="result-section-label">
                                  <Shield size={15} />
                                  Manifest Analysis
                                </div>

                                <div className="url-intelligence-grid">
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">ANALYSIS STATUS</span>
                                    <strong>{manifest.analysis_completed ? "Completed" : "Incomplete"}</strong>
                                  </div>
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">COMPONENTS</span>
                                    <strong>{manifest.component_count ?? components.length}</strong>
                                  </div>
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">EXPORTED COMPONENTS</span>
                                    <strong>{manifest.exported_component_count ?? manifest.exported_components?.length ?? 0}</strong>
                                  </div>
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">BOOT RECEIVERS</span>
                                    <strong>{manifest.boot_receiver_count ?? 0}</strong>
                                  </div>
                                </div>

                                {components.length > 0 ? (
                                  <div className="professional-reasons-list">
                                    {components.map((component: any, index: number) => (
                                      <div className="professional-reason" key={`${component.name ?? "component"}-${index}`}>
                                        <span className="reason-number">{String(index + 1).padStart(2, "0")}</span>
                                        <div className="min-w-0">
                                          <strong className="break-all">{component.name ?? "Unnamed component"}</strong>
                                          <p>
                                            Type: {component.component_type ?? "Unknown"} Ã‚Â·
                                            Exported: {component.exported ? "Yes" : "No"} Ã‚Â·
                                            Intent filters: {component.intent_filter_count ?? 0}
                                          </p>
                                          {component.permission && (
                                            <p className="break-all">Permission: {component.permission}</p>
                                          )}
                                          {component.is_boot_receiver && (
                                            <p>Boot receiver detected</p>
                                          )}
                                        </div>
                                      </div>
                                    ))}
                                  </div>
                                ) : (
                                  <p className="professional-empty">No manifest components available.</p>
                                )}

                                {manifest.note && <p className="professional-empty">{manifest.note}</p>}
                              </div>

                              {/* DEX ANALYSIS */}
                              <div className="professional-findings">
                                <div className="result-section-label">
                                  <FileSearch size={15} />
                                  DEX Static Analysis
                                </div>

                                <div className="url-intelligence-grid">
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">SCANNED DEX FILES</span>
                                    <strong>{scannedDex.length}</strong>
                                  </div>
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">BYTES SCANNED</span>
                                    <strong>{dex.bytes_scanned ?? 0}</strong>
                                  </div>
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">DEX FINDINGS</span>
                                    <strong>{dex.findings?.length ?? 0}</strong>
                                  </div>
                                  <div className="url-intelligence-item">
                                    <span className="url-intelligence-label">SKIPPED FILES</span>
                                    <strong>{skippedDex.length}</strong>
                                  </div>
                                </div>

                                <p className="url-intelligence-label">SCANNED FILES</p>
                                <p className="break-all">{scannedDex.length ? scannedDex.join(", ") : "No DEX files scanned."}</p>

                                {skippedDex.length > 0 && (
                                  <div className="professional-reasons-list">
                                    {skippedDex.map((item: any, index: number) => (
                                      <p className="professional-empty" key={index}>
                                        {item.file ?? "DEX file"}: {item.reason ?? item.detail ?? "Skipped"}
                                      </p>
                                    ))}
                                  </div>
                                )}

                                {dexUrls.length > 0 && (
                                  <div className="professional-reasons-list">
                                    <span className="url-intelligence-label">EXTRACTED URLS</span>
                                    {dexUrls.slice(0, 30).map((url: string, index: number) => (
                                      <div className="professional-reason" key={`${url}-${index}`}>
                                        <span className="reason-number">{String(index + 1).padStart(2, "0")}</span>
                                        <p className="break-all">{url}</p>
                                      </div>
                                    ))}
                                  </div>
                                )}

                                {dex.note && <p className="professional-empty">{dex.note}</p>}
                              </div>

                              {/* SCORE BREAKDOWN */}
                              <div className="professional-findings">
                                <div className="result-section-label">
                                  <Activity size={15} />
                                  Risk Score Breakdown
                                </div>

                                {[
                                  ["Permission Contribution", breakdown.permission_contribution],
                                  ["DEX Static Reference Contribution", breakdown.dex_static_reference_contribution],
                                  ["Manifest Security Contribution", breakdown.manifest_security_contribution],
                                ].map(([label, value]) => (
                                  <div className="url-intelligence-item" key={String(label)}>
                                    <span className="url-intelligence-label">{label}</span>
                                    <strong>{value ?? 0}</strong>
                                  </div>
                                ))}
                              </div>

                              {/* WARNINGS + LIMITATIONS */}
                              {(warnings.length > 0 || assessment.limitation) && (
                                <div className="professional-findings">
                                  <div className="result-section-label">
                                    <Info size={15} />
                                    Warnings & Analysis Limitations
                                  </div>

                                  {warnings.map((warning: string, index: number) => (
                                    <p className="professional-empty" key={`${warning}-${index}`}>
                                      Ã¢â‚¬Â¢ {warning}
                                    </p>
                                  ))}

                                  <p className="professional-empty">
                                    {assessment.limitation ?? "This analysis is limited to static inspection."}
                                  </p>
                                </div>
                              )}

                              {/* RECOMMENDATION */}
                              <div className={`professional-recommendation ${riskTone}`}>
                                <div className="recommendation-title">
                                  <ShieldCheck size={17} />
                                  Recommended action
                                </div>
                                <p>
                                  {assessment.risk_level === "HIGH"
                                    ? "Treat this APK as potentially risky. Avoid installing it until its indicators have been manually reviewed."
                                    : assessment.risk_level === "MEDIUM"
                                      ? "Review the detected permissions, manifest components and DEX indicators before installing."
                                      : "No strong configured indicators were detected. This static result does not guarantee that the APK is safe."}
                                </p>
                              </div>

                              <div className="result-disclaimer">
                                <Info size={14} />
                                Static analysis only. The APK was not installed or executed. This is not a definitive malware verdict.
                              </div>
                              </details>
                              </div>
                            </div>
                          );
                        })()}
                      </>
                    ) : (
                      /* MESSAGE RESULT - EXISTING FLOW */
                      <>
                        <div className="professional-result-grid">
                          <div className="professional-score-card">
                            <span className="result-section-label">
                              RISK SCORE
                            </span>

                            <div className="professional-score-value">
                              {riskScore !== null ? riskScore : "?"}
                              {riskScore !== null && <small>/100</small>}
                            </div>

                            {riskScore !== null && (
                              <div className="professional-score-track">
                                <motion.div
                                  className={`professional-score-fill ${riskTone}`}
                                  initial={{ width: 0 }}
                                  animate={{
                                    width: `${Math.max(
                                      0,
                                      Math.min(100, riskScore)
                                    )}%`,
                                  }}
                                  transition={{ duration: 0.8 }}
                                />
                              </div>
                            )}

                            <p>Risk score reported by the analysis engine</p>
                          </div>

                          <div className="professional-summary-card">
                            <div className="result-section-label">
                              <Activity size={15} />
                              Assessment
                            </div>

                            <h4>{getAssessmentTitle(riskTone)}</h4>

                            <p>
                              {getAssessmentDescription(scanResult, riskTone, activeType)}
                            </p>
                          </div>
                        </div>

                        {/* DETECTED ANALYSIS */}
                        <div className="professional-findings">
                          <div className="result-section-label">
                            <Activity size={15} />
                            Detected Analysis
                          </div>

                          <p className="professional-empty">
                            Independent security scores from the TRACEON intelligence engines.
                          </p>

                          <div className="professional-result-grid">
                            <div className="professional-score-card">
                              <span className="result-section-label">
                                MESSAGE ENGINE SCORE
                              </span>
                              <div className="professional-score-value">
                                {scanResult?.message_risk_score ??
                                  scanResult?.risk_fusion?.message_risk_score ??
                                  "?"}
                                <small>/100</small>
                              </div>
                              <span className="risk-badge">
                                {String(
                                  scanResult?.message_risk_level ??
                                  scanResult?.risk_fusion?.message_risk_level ??
                                  "UNKNOWN"
                                ).toUpperCase()}
                              </span>
                            </div>

                            <div className="professional-score-card">
                              <span className="result-section-label">
                                TRACEON URL SCORE
                              </span>
                              <div className="professional-score-value">
                                {scanResult?.url_risk_score ??
                                  scanResult?.embedded_url_security_analysis?.overall_risk_score ??
                                  "?"}
                                <small>/100</small>
                              </div>
                              <span className="risk-badge">
                                {String(
                                  scanResult?.url_risk_level ??
                                  scanResult?.embedded_url_security_analysis?.overall_risk_level ??
                                  "NO URL / UNKNOWN"
                                ).toUpperCase()}
                              </span>
                            </div>

                            <div className="professional-score-card">
                              <span className="result-section-label">
                                FINAL TRACEON SCORE
                              </span>
                              <div className="professional-score-value">
                                {scanResult?.risk_score ?? "?"}
                                <small>/100</small>
                              </div>
                              <span className={`risk-badge ${riskTone}`}>
                                {riskLevel}
                              </span>
                            </div>
                          </div>

                          {Array.isArray(scanResult?.extracted_urls) &&
                            scanResult.extracted_urls.length > 0 && (
                              <div className="professional-reasons-list">
                                <p className="url-intelligence-label">
                                  URLs extracted from message
                                </p>

                                {scanResult.extracted_urls.slice(0, 5).map(
                                  (url: string, index: number) => (
                                    <div
                                      className="professional-reason"
                                      key={`${url}-${index}`}
                                    >
                                      <span className="reason-number">
                                        {String(index + 1).padStart(2, "0")}
                                      </span>
                                      <p className="break-all">{url}</p>
                                    </div>
                                  )
                                )}
                              </div>
                            )}

                          {scanResult?.total_urls === 0 && (
                            <p className="professional-empty">
                              No URL detected. Message risk is assessed independently by the TRACEON Message Engine.
                            </p>
                          )}
                        </div>
                        {/* REASONS */}
                        {reasons.length > 0 && (
                          <div className="professional-findings">
                            <div className="result-section-label">
                              <AlertTriangle size={15} />
                              Why this result?
                            </div>

                            <div className="professional-reasons-list">
                              {reasons.map((reason, index) => (
                                <div
                                  className="professional-reason"
                                  key={`${index}-${reason}`}
                                >
                                  <span className="reason-number">
                                    {String(index + 1).padStart(2, "0")}
                                  </span>
                                  <p>{reason}</p>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}

                        {/* RECOMMENDATION */}
                        <div className={`professional-recommendation ${riskTone}`}>
                          <div className="recommendation-title">
                            <ShieldCheck size={17} />
                            Recommended action
                          </div>

                          <p>{recommendation}</p>
                        </div>

                        {/* DISCLAIMER */}
                        <div className="result-disclaimer">
                          <Info size={14} />
                          Automated assessment only. Verify suspicious content
                          independently before taking action.
                        </div>
                      </>
                    )}

                    {/* RESULT ACTIONS */}
                    <div className="result-actions">
                      <button
                        className="result-reset-button"
                        onClick={resetScanner}
                      >
                        <X size={15} />
                        Clear result
                      </button>

                      <button
                        className="result-again-button"
                        onClick={speakAnalysis}
                        disabled={voiceLoading}
                      >
                        <Volume2 size={15} />
                        {voiceLoading
                          ? "Generating voice..."
                          : voicePlaying
                            ? "Stop voice"
                            : "Listen to Analysis"}
                      </button>

                      <button
                        className="result-again-button"
                        onClick={runCheck}
                        disabled={loading}
                      >
                        <Zap size={15} />
                        Analyze again
                      </button>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>

              {/* SCAN CONTROLS */}
              <div className="scan-controls">
                <span>
                  <LockKeyhole size={14} />
                  Do not submit passwords, OTPs or banking PINs.
                </span>

                <button
                  className={`scan-button ${loading ? "scan-button-loading" : ""}`}
                  onClick={runCheck}
                  disabled={loading}
                >
                  <Zap size={16} />
                  {loading
                    ? "Analyzing..."
                    : activeType === "url"
                      ? "Analyze URL"
                      : "Analyze Message"}
                  {loading ? (
                    <Activity size={16} className="scan-button-spin" />
                  ) : (
                    <ArrowRight size={16} />
                  )}
                </button>
              </div>
            </div>
          </div>

          {/* PRIVACY NOTE */}
          <div className="privacy-note">
            <ShieldCheck size={15} />
            <span>
              Message and URL analysis is processed through the connected TRACEON AI backend.
            </span>
          </div>
        </motion.section>
                {/* TOOLS */}
        <motion.section
          {...sectionMotion}
          className="tools-section scroll-mt-24"
          id="tools"
        >
          <div className="section-heading">
            <div>
              <div className="section-kicker">PROTECTION CENTER</div>
              <h2>One platform. Multiple threat checks.</h2>
              <p>Choose the right checker for suspicious digital content.</p>
            </div>

            <span className="tools-count">06 CHECK TYPES</span>
          </div>

          <div className="tools-grid">
            {scanOptions.map((tool, index) => {
              const Icon = tool.icon;

              return (
                <motion.button
                  key={tool.id}
                  className="tool-card group"
                  whileHover={{ y: -4 }}
                  whileTap={{ scale: 0.985 }}
                  onClick={() => {
                    selectType(tool.id);
                    document.getElementById("scanner")?.scrollIntoView({
                      behavior: "smooth",
                    });
                  }}
                >
                  <div className="tool-card-top">
                    <div className="tool-card-icon group-hover:scale-105">
                      <Icon size={21} />
                    </div>
                    <span>0{index + 1}</span>
                  </div>

                  <strong>{tool.label} checker</strong>
                  <p>{tool.description}</p>

                  <span className="tool-link">
                    Check now <ArrowRight size={14} />
                  </span>
                </motion.button>
              );
            })}
          </div>
        </motion.section>

        {/* HISTORY */}
        <motion.section
          {...sectionMotion}
          className="history-section scroll-mt-24"
          id="history"
        >
          <div className="section-heading">
            <div>
              <div className="section-kicker">YOUR ACTIVITY</div>
              <h2>Recent checks</h2>
              <p>Your recent scan activity will appear here.</p>
            </div>

            <div className="history-filter">
              <History size={15} />
              Activity history
            </div>
          </div>

          <div className="history-empty">
            <div className="history-icon">
              <Clock3 size={22} />
            </div>
            <strong>No checks yet</strong>
            <p>
              Completed checks will appear here after history storage is implemented.
            </p>
          </div>
        </motion.section>

        {/* FOOTER */}
        <footer className="site-footer">
          <a className="logo footer-logo" href="#home">
            <span className="logo-mark">
              <Shield size={17} />
            </span>

            <span className="logo-copy">
              <strong>
                TRACEON<span> AI</span>
              </strong>
              <small>CYBER PROTECTION</small>
            </span>
          </a>

          <span>Designed for safer digital decisions.</span>

          <span className="footer-status">
            <i />
            Frontend connected
          </span>
        </footer>
      </main>
    </div>
  );
}

export default App;



















