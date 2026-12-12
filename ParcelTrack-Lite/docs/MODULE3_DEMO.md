# Module 3 live demo

**Owner:** Md Abu Zarif Hossain  
**Matric number:** 297222  
**Target length:** 2–3 minutes

Use only the fictional preview records. Do not demonstrate with real recipient details.

## Run-through

1. **Introduce the module (15 seconds).** “Module 3 handles admin rider assignment and the rider delivery workflow. It records each status change with the acting user and time, and requires a validated proof image for a final outcome.”
2. **Show the admin dashboard (25 seconds).** Point out the five status totals and parcel queue. Open a Registered parcel and note its numeric parcel ID.
3. **Assign a rider (25 seconds).** Return to the dashboard, enter the parcel ID, choose an active rider, and submit. Show the parcel as Assigned.
4. **Show the rider workflow (45 seconds).** Sign in as that rider. Show the assigned parcel and mark it Out for Delivery. Then select Delivered or Failed, attach a small valid JPG/PNG, and save.
5. **Show the saved result (25 seconds).** Sign back in as Admin. Show the updated status/count and open parcel details to show the status history.
6. **Explain security evidence (30 seconds).** Summarize the automated checks: a Rider cannot assign parcels; a Rider cannot read another rider’s parcel; invalid transitions and missing proof are rejected; fake and oversized images are rejected; parcel-ID injection receives a generic validation response. Mention that the API enforces roles independently of the page navigation.

## Evidence in the repository

- `api/modules/m3_delivery.py` implements server-side assignment, rider ownership checks, status transitions, photo validation/storage, and status/audit history.
- [tests/test_security.py](../tests/test_security.py) contains the automated cases. Run them with `python -m pytest -q` after installing [requirements-dev.txt](../requirements-dev.txt).
- [TEST_CASES.md](TEST_CASES.md) records expected and actual results. The automated suite passed locally on 11 December 2026; the browser walkthrough above remains for the owner’s live presentation.

## Before presenting

- Start both services using the Quick Start instructions in [README.md](../README.md).
- Prepare one Registered parcel and one active Rider in the local fictional database.
- Keep one small, valid JPG/PNG proof image ready.
- Avoid submitting the final status before the demonstration; the demo record is a terminal state.
