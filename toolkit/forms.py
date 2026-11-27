from django import forms

MAX_MB = 50


class EvidenceUploadForm(forms.Form):
    case_id = forms.CharField(max_length=40, label="Case ID", help_text="e.g. CASE-2026-001")
    file = forms.FileField()
    notes = forms.CharField(widget=forms.Textarea(attrs={"rows": 2}), required=False)

    def clean_file(self):
        f = self.cleaned_data["file"]
        if f.size > MAX_MB * 1024 * 1024:
            raise forms.ValidationError(f"File is larger than {MAX_MB} MB.")
        return f


class VerifyForm(forms.Form):
    file = forms.FileField(label="Re-upload the file to verify it is unchanged")


class PasswordForm(forms.Form):
    password = forms.CharField(widget=forms.PasswordInput(render_value=False), max_length=128)
