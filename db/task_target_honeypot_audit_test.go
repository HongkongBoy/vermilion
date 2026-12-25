package db

import "testing"

func TestClassifyTaskTargetHoneypotServiceUsesDisplayedAssessment(t *testing.T) {
	cases := []struct {
		name               string
		assessment         string
		state              string
		reviewInconclusive bool
		want               taskTargetHoneypotServiceClassification
	}{
		{
			name:       "shadow suspicion remains pending",
			assessment: "suspected",
			state:      TaskTargetHoneypotLLMAssessmentShadow,
			want:       taskTargetHoneypotServiceClassification{pending: true},
		},
		{
			name:               "displayed suspicion overrides an inconclusive review",
			assessment:         "suspected",
			state:              TaskTargetHoneypotLLMAssessmentDisplayed,
			reviewInconclusive: true,
			want:               taskTargetHoneypotServiceClassification{suspicious: true},
		},
		{
			name:       "displayed inconclusive result",
			assessment: "inconclusive",
			state:      TaskTargetHoneypotLLMAssessmentDisplayed,
			want:       taskTargetHoneypotServiceClassification{inconclusive: true},
		},
		{
			name:       "displayed normal result remains a candidate",
			assessment: "normal",
			state:      TaskTargetHoneypotLLMAssessmentDisplayed,
			want:       taskTargetHoneypotServiceClassification{candidate: true, pending: true},
		},
		{
			name:               "review inconclusive without visible suspicion",
			assessment:         "suspected",
			state:              TaskTargetHoneypotLLMAssessmentShadow,
			reviewInconclusive: true,
			want:               taskTargetHoneypotServiceClassification{inconclusive: true},
		},
		{
			name:       "failed assessment remains pending",
			assessment: "suspected",
			state:      TaskTargetHoneypotLLMAssessmentFailed,
			want:       taskTargetHoneypotServiceClassification{pending: true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyTaskTargetHoneypotService(tc.assessment, tc.state, tc.reviewInconclusive); got != tc.want {
				t.Fatalf("classification=%+v, want %+v", got, tc.want)
			}
		})
	}
}
