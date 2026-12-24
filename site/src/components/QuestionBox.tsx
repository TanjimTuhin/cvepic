import { useId, useState } from "preact/hooks";
import { MAX_ANSWER_LENGTH, checkAnswer, normaliseAnswer } from "../lib/answers";
import { t } from "../lib/i18n";
import { hintCost, questionPoints, type Difficulty, type Question } from "../lib/questions";

interface Props {
  question: Question;
  difficulty: Difficulty;
  /** Points earned when already solved, else null. */
  solvedPoints: number | null;
  hintUsed: boolean;
  onHint: () => void;
  onSolved: (points: number) => void;
}

type Feedback = "correct" | "incorrect" | "empty" | null;

const ICONS = {
  // check mark and a cross: different shapes, not only colours
  correct: "M9 16.2 4.8 12l-1.4 1.4L9 19 21 7l-1.4-1.4z",
  incorrect: "M19 6.4 17.6 5 12 10.6 6.4 5 5 6.4 10.6 12 5 17.6 6.4 19 12 13.4 17.6 19 19 17.6 13.4 12z",
};

function Icon({ kind }: { kind: keyof typeof ICONS }) {
  return (
    <svg aria-hidden="true" focusable="false" width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
      <path d={ICONS[kind]} />
    </svg>
  );
}

/**
 * One question (short text, multiple choice or flag) with a Check button, a Hint button and
 * feedback as text + icon. The answer is checked against the question's hashes; the learner's
 * text is never shown back or rendered as HTML.
 */
export default function QuestionBox({ question, difficulty, solvedPoints, hintUsed, onHint, onSolved }: Props) {
  const id = useId();
  const [value, setValue] = useState("");
  const [feedback, setFeedback] = useState<Feedback>(null);
  const [checking, setChecking] = useState(false);
  const solved = solvedPoints !== null;
  const worth = questionPoints(difficulty, hintUsed);

  const submit = async (e: Event) => {
    e.preventDefault();
    if (solved || checking) return;
    if (normaliseAnswer(value) === "") {
      setFeedback("empty");
      return;
    }
    setChecking(true);
    const ok = await checkAnswer(question, value).catch(() => false);
    setChecking(false);
    setFeedback(ok ? "correct" : "incorrect");
    if (ok) onSolved(worth);
  };

  const inputId = `${id}-input`;
  return (
    <div class="question" data-question={question.id}>
      <form onSubmit={submit} noValidate>
        {question.kind === "choice" ? (
          <fieldset class="question-choices">
            <legend class="question-prompt">{question.prompt}</legend>
            {question.options.map((o) => (
              <label key={o.value} class="question-choice">
                <input
                  type="radio"
                  name={`${id}-choice`}
                  value={o.value}
                  checked={value === o.value}
                  disabled={solved}
                  onChange={() => setValue(o.value)}
                />{" "}
                <span>{o.label}</span>
              </label>
            ))}
          </fieldset>
        ) : (
          <>
            <label for={inputId} class="question-prompt">
              {question.prompt}
            </label>
            <input
              id={inputId}
              type="text"
              class={question.kind === "flag" ? "question-input question-input-flag" : "question-input"}
              maxLength={MAX_ANSWER_LENGTH}
              autoComplete="off"
              autoCapitalize="off"
              spellcheck={false}
              placeholder={question.kind === "flag" ? t("questionBox.flagPlaceholder") : undefined}
              value={value}
              disabled={solved}
              onInput={(e) => setValue((e.currentTarget as HTMLInputElement).value)}
            />
          </>
        )}
        <p class="question-points">
          {solved
            ? t("questionBox.solved", { points: solvedPoints })
            : hintUsed
              ? t("questionBox.pointsAfterHint", { points: worth })
              : t("questionBox.points", { points: worth })}
        </p>
        <div class="question-actions">
          <button type="submit" class="button" disabled={solved || checking}>
            {t("questionBox.submit")}
          </button>
          {!hintUsed && !solved && (
            <button type="button" class="button button-secondary" onClick={onHint}>
              {t("questionBox.hint", { cost: hintCost(difficulty) })}
            </button>
          )}
        </div>
      </form>
      {hintUsed && (
        <p class="question-hint">
          <span class="question-hint-label">{t("questionBox.hintLabel")}</span> <span>{question.hint}</span>
        </p>
      )}
      <p role="status" class="question-status">
        {checking && t("questionBox.checking")}
        {!checking && feedback === "correct" && (
          <span class="question-feedback question-feedback-correct">
            <Icon kind="correct" /> {t("questionBox.correct", { points: solvedPoints ?? worth })}
          </span>
        )}
        {!checking && feedback === "incorrect" && (
          <span class="question-feedback question-feedback-incorrect">
            <Icon kind="incorrect" /> {t("questionBox.incorrect")}
          </span>
        )}
        {!checking && feedback === "empty" && <span class="question-feedback">{t("questionBox.empty")}</span>}
      </p>
    </div>
  );
}
