<?php
if(isset($_POST['login']))
{
$email=trim($_POST['email'] ?? '');
$password=$_POST['password'] ?? '';
$sql ="SELECT EmailId,Password,FullName FROM tblusers WHERE EmailId=:email";
$query= $dbh -> prepare($sql);
$query-> bindParam(':email', $email, PDO::PARAM_STR);
$query-> execute();
$user=$query->fetch(PDO::FETCH_OBJ);
$legacyPassword=$user && hash_equals($user->Password, md5($password));
if($user && (password_verify($password, $user->Password) || $legacyPassword))
{
if($legacyPassword)
{
$newPassword=password_hash($password, PASSWORD_DEFAULT);
$update=$dbh->prepare("UPDATE tblusers SET Password=:password WHERE EmailId=:email");
$update->bindParam(':password', $newPassword, PDO::PARAM_STR);
$update->bindParam(':email', $email, PDO::PARAM_STR);
$update->execute();
}
session_regenerate_id(true);
$_SESSION['login']=$user->EmailId;
$_SESSION['fname']=$user->FullName;
echo "<script>window.location.replace(window.location.pathname);</script>";
} else{
if(isset($_POST['login_page']))
{
echo "<script>window.location.replace('login.html?error=invalid');</script>";
}
else
{
echo "<script>alert('Invalid email or password');</script>";
}
}

}

?>

<div class="modal fade" id="loginform">
  <div class="modal-dialog" role="document">
    <div class="modal-content">
      <div class="modal-header">
        <button type="button" class="close" data-dismiss="modal" aria-label="Close"><span aria-hidden="true">&times;</span></button>
        <h3 class="modal-title">Login</h3>
      </div>
      <div class="modal-body">
        <div class="row">
          <div class="login_wrap">
            <div class="col-md-12 col-sm-6">
              <form method="post">
                <div class="form-group">
                  <input type="email" class="form-control" name="email" placeholder="Email address*">
                </div>
                <div class="form-group">
                  <input type="password" class="form-control" name="password" placeholder="Password*">
                </div>
                <div class="form-group checkbox">
                  <input type="checkbox" id="remember">
               
                </div>
                <div class="form-group">
                  <input type="submit" name="login" value="Login" class="btn btn-block">
                </div>
              </form>
            </div>
           
          </div>
        </div>
      </div>
      <div class="modal-footer text-center">
        <p>Don't have an account? <a href="#signupform" data-toggle="modal" data-dismiss="modal">Signup Here</a></p>
        <p><a href="#forgotpassword" data-toggle="modal" data-dismiss="modal">Forgot Password ?</a></p>
      </div>
    </div>
  </div>
</div>