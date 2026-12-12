<?php
declare(strict_types=1);

function m3_status_key(string $status): string {
    return strtolower(str_replace(' ', '-', $status));
}

function page_admin(): void {
    login_required(['admin']);
    $summary=api_request('GET','/admin/dashboard');
    $parcels=api_request('GET','/admin/parcels');
    $riders=api_request('GET','/auth/riders');
    render_header('Delivery operations');

    $counts=$summary['data']['counts']??[];
    $total=(int)($summary['data']['total']??array_sum($counts));
    $currentPage=(string)($_GET['page']??'admin');
    $boardAttrs=$currentPage==='admin'?' class="is-active" aria-current="page"':'';
    $ridersAttrs=$currentPage==='riders'?' class="is-active" aria-current="page"':'';
    $trackAttrs=$currentPage==='track'?' class="is-active" aria-current="page"':'';
    echo '<div class="m3-dashboard m3-admin-dashboard">';
    echo '<aside class="m3-sidebar" aria-label="Admin navigation"><div class="m3-sidebar-profile">';
    echo '<span class="m3-avatar" aria-hidden="true">PT</span><span><strong>ParcelTrack</strong><small>Operations admin</small></span></div>';
    echo '<p class="m3-sidebar-label">WORKSPACE</p><nav class="m3-sidebar-nav">';
    echo '<a'.$boardAttrs.' href="'.h(url_for('admin')).'"><span aria-hidden="true">⌂</span>Delivery board</a>';
    echo '<a href="#queue"><span aria-hidden="true">↗</span>Parcel queue</a>';
    echo '<a'.$ridersAttrs.' href="'.h(url_for('riders')).'"><span aria-hidden="true">♙</span>Rider accounts</a>';
    echo '<a'.$trackAttrs.' href="'.h(url_for('track')).'"><span aria-hidden="true">⌕</span>Track parcel</a></nav>';
    echo '<div class="m3-sidebar-status"><span></span>Dispatch workspace</div></aside>';
    echo '<div class="m3-admin-main"><header class="m3-page-banner"><div class="m3-title-copy"><p>PARCELTRACK <span>/</span> FIELD OPERATIONS</p>';
    echo '<h1 class="m3-title-lockup">Delivery operations</h1>';
    echo '<small>One clear view of every handoff, from intake to arrival.</small></div>';
    echo '<div class="m3-banner-aside"><span class="m3-board-stamp"><i></i> LIVE BOARD</span><span>North region<br>Parcel movement</span></div></header>';
    echo '<div class="m3-admin-content">';

    if ($summary['status']===200) {
        echo '<section class="m3-overview" aria-label="Parcel status overview">';
        echo '<div class="m3-overview-intro"><div><p class="m3-section-kicker">LIVE OVERVIEW</p><h2>Parcel status</h2></div>';
        echo '<div class="m3-total"><strong>'.h($total).'</strong><span>Total parcels</span></div></div>';
        echo '<div class="m3-stats">';
        $icons=['registered'=>'＋','assigned'=>'↗','out-for-delivery'=>'→','delivered'=>'✓','failed'=>'!'];
        foreach ($counts as $status=>$count) {
            $key=m3_status_key((string)$status);
            echo '<article class="m3-stat m3-stat-'.$key.'"><div class="m3-stat-top"><span>'.h($status).'</span>';
            echo '<span class="m3-status-icon" aria-hidden="true">'.h($icons[$key]??'·').'</span></div>';
            echo '<div class="m3-stat-bottom"><strong>'.h($count).'</strong><span>parcels</span></div></article>';
        }
        echo '</div></section>';
    } else {
        echo '<div class="alert alert-error">'.h(problem($summary)).'</div>';
    }

    echo '<div class="m3-admin-grid">';
    echo '<section class="panel m3-panel m3-parcels-panel" id="queue"><div class="m3-panel-heading"><div><p class="m3-section-kicker">DISPATCH QUEUE</p>';
    echo '<h2>All parcels</h2><p class="muted">Review parcel status and current rider assignment.</p></div>';
    echo '<span class="m3-count-pill">'.h(count($parcels['data']['parcels']??[])).' shown</span></div>';
    if ($parcels['status']===200) {
        parcel_table($parcels['data']['parcels']??[],true);
    } else {
        echo '<div class="m3-inline-error">'.h(problem($parcels)).'</div>';
    }
    echo '</section>';

    echo '<aside class="panel m3-panel m3-assignment-panel" id="dispatch"><div class="m3-dispatch-mark" aria-hidden="true">↗</div>';
    echo '<p class="m3-section-kicker">QUICK ACTION</p><h2>Assign a rider</h2>';
    echo '<p class="m3-assignment-copy">Choose a parcel and an active rider to keep every delivery moving.</p>';
    $assignable=array_values(array_filter($parcels['data']['parcels']??[],static fn($p)=>!in_array($p['status']??'', ['Delivered','Failed'],true)));
    $activeRiders=array_values(array_filter($riders['data']['riders']??[],static fn($r)=>!empty($r['is_active'])));
    if ($parcels['status']===200 && $assignable && $activeRiders) {
        post_form_start('parcel-assign','m3-assignment-form');
        echo '<label class="field">Parcel to move<span class="m3-field-hint">Completed deliveries are removed from this list.</span>';
        echo '<select name="parcel_id" required><option value="">Choose an open parcel</option>';
        foreach ($assignable as $p) echo '<option value="'.h($p['id']).'">#'.h($p['id']).' · '.h($p['tracking_number']).' · '.h($p['status']).'</option>';
        echo '</select></label>';
        echo '<label class="field">Assign to<select name="rider_id" required><option value="">Choose an active rider</option>';
        foreach ($activeRiders as $r) echo '<option value="'.h($r['id']).'">'.h($r['name']).' · #'.h($r['id']).'</option>';
        echo '</select></label>';
        echo '<button class="btn m3-assign-button" type="submit">Assign parcel <span aria-hidden="true">→</span></button></form>';
    } else {
        if ($parcels['status']!==200) echo '<div class="m3-inline-error">'.h(problem($parcels)).'</div>';
        elseif (!$activeRiders) echo '<div class="m3-inline-note">No active riders are available. Rider accounts are managed from the shared account page.</div>';
        else echo '<div class="m3-inline-note">There are no open parcels waiting for assignment.</div>';
    }
    echo '<p class="m3-security-note"><span aria-hidden="true">✓</span> Only active riders can receive assignments.</p>';
    echo '</aside></div></div></div></div>';
    render_footer();
}

function page_rider(): void {
    login_required(['rider']);
    $res=api_request('GET','/rider/parcels');
    render_header('My deliveries');
    $deliveries=$res['data']['parcels']??[];
    $active=array_values(array_filter($deliveries,static fn($p)=>in_array($p['status'],['Assigned','Out for Delivery'],true)));

    echo '<div class="m3-dashboard m3-rider-dashboard">';
    echo '<header class="m3-heading"><div><p class="m3-section-kicker">PARCELTRACK / RIDER WORKSPACE</p>';
    echo '<h1 class="m3-rider-title"><span>My</span> route</h1><p class="m3-lede">Assigned stops, next actions, and proof in one place.</p></div>';
    echo '<div class="m3-rider-counter"><strong>'.h(count($active)).'</strong><span>open<br>deliveries</span></div></header>';

    if ($res['status']!==200) {
        echo '<div class="alert alert-error">'.h(problem($res)).'</div>';
    } elseif (!$active) {
        echo '<section class="m3-empty-state"><span class="m3-empty-icon" aria-hidden="true">✓</span>';
        echo '<p class="m3-section-kicker">ALL CAUGHT UP</p><h2>No active deliveries</h2>';
        echo '<p>New parcels assigned to you will appear here.</p></section>';
    } else {
        echo '<section class="m3-delivery-list" aria-label="Active assigned deliveries">';
        foreach ($active as $p) {
            $status=(string)$p['status'];
            $isAssigned=$status==='Assigned';
            echo '<article class="m3-delivery-card"><div class="m3-delivery-top"><div><p class="m3-section-kicker">DELIVERY · #'.h($p['id']).'</p>';
            echo '<h2 class="mono">'.h($p['tracking_number']).'</h2></div>';
            echo '<span class="chip m3-chip-'.m3_status_key($status).'">'.h($status).'</span></div>';
            $route=['Registered','Assigned','Out for Delivery','Outcome'];
            $currentStep=$isAssigned?1:2;
            echo '<ol class="m3-route-progress" aria-label="Delivery progress">';
            foreach ($route as $index=>$label) {
                $stepClass=$index<$currentStep?'is-complete':($index===$currentStep?'is-current':'');
                echo '<li class="'.$stepClass.'"><span></span><small>'.h($label).'</small></li>';
            }
            echo '</ol>';
            echo '<div class="m3-recipient"><span class="m3-recipient-icon" aria-hidden="true">⌖</span><div><strong>'.h($p['recipient_name']).'</strong>';
            echo '<p>'.h($p['recipient_address']).'</p></div></div>';
            echo '<div class="m3-next-step"><span class="m3-next-dot"></span><span>'.($isAssigned?'Start this delivery by marking it out for delivery.':'Complete the delivery with a proof photo.').'</span></div>';
            echo '<form method="post" enctype="multipart/form-data" class="m3-update-form">';
            csrf_field();
            echo '<input type="hidden" name="action" value="status-update"><input type="hidden" name="parcel_id" value="'.h($p['id']).'">';
            echo '<label class="field">Update status<select name="status" required>';
            if ($isAssigned) echo '<option value="Out for Delivery">Out for Delivery</option>';
            else echo '<option value="Delivered">Delivered</option><option value="Failed">Failed</option>';
            echo '</select></label>';
            echo '<label class="field m3-photo-field">Proof photo <span class="m3-field-hint">Required for Delivered or Failed · JPG or PNG · up to 3 MB</span>';
            echo '<input type="file" name="proof" accept=".jpg,.jpeg,.png,image/jpeg,image/png"></label>';
            echo '<button class="btn m3-update-button" type="submit">Save delivery update <span aria-hidden="true">→</span></button></form>';
            echo '<a class="m3-record-link" href="'.h(url_for('parcel',['id'=>$p['id']])).'">Open parcel record and history <span aria-hidden="true">↗</span></a>';
            echo '</article>';
        }
        echo '</section>';
    }
    echo '</div>';
    render_footer();
}
