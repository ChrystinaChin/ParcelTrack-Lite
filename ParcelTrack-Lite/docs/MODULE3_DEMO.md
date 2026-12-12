# Module 3 presentation

Hi, I’m Md Abu Zarif Hossain, and my part of ParcelTrack Lite is Module 3: delivery updates and the admin dashboard.

In the admin workspace, I can see parcel totals grouped by delivery status and review the parcel queue. An administrator can assign an open parcel to an active rider. The parcel then appears in that rider’s “My Deliveries” workspace.

From the rider workspace, the rider can move an assigned parcel to “Out for Delivery” and then record a final outcome as “Delivered” or “Failed.” A proof image is required for a final outcome. The application accepts valid JPG or PNG images within the size limit and keeps those images in private storage.

Each change is saved with its time and the account that made it. The parcel history shows the sequence from registration through assignment and delivery, while the admin dashboard reflects the updated status totals.

I also added server-side checks for the delivery workflow. The API restricts assignment to administrators, limits riders to their own parcels, rejects invalid status changes, and validates proof images. The automated security suite covers these cases, including fake and oversized images, missing proof, access restrictions, and parcel-ID injection.

My implementation is in `api/modules/m3_delivery.py` and the Module 3 screens are in `php/src/m3_pages.php`. The related security cases are in [tests/test_security.py](../tests/test_security.py), and the recorded outcomes are in [TEST_CASES.md](TEST_CASES.md).
